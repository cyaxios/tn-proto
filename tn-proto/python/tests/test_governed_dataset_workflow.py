"""Dataset editions use Rust-owned acceptance and the ordinary signed TN envelope."""

import pytest

import tn
from tn import governed as g


POLICY = """---
version: 1
schema: tn-agents-policy@v1
---
## market.prices
### instruction
Prepare approved prices.
### use_for
Portfolio research.
### do_not_use_for
Redistribution.
### consequences
Review.
### on_violation_or_error
Refuse.
"""


def approved_use():
    return g.UseContext("analytics", "portfolio_analysis", "join_prices")


def downstream_use():
    return g.UseContext("deepvest", "portfolio_analysis", "calculate")


def open_metadata(session, obj, group):
    admitted = session.governance(obj).accept(
        use=g.UseContext("tests", "metadata", "inspect_metadata"), groups=[group], decide=lambda _: True
    )
    return session.open(admitted, [group])


@pytest.fixture
def workflow():
    with g.Session(POLICY, groups=["finance", "audit", "policy_revision", "dataset_edition", "default"]) as session:
        dag = g.PolicyDag()
        catalog = g.DatasetCatalog()
        entries = []
        administration = session.policy("market.prices")
        for version, edition in [("1", "close-2026-09-07"), ("2", "close-2026-09-08")]:
            revision_draft = g.PolicyRevisionDraft.from_markdown(
                session.did, POLICY.replace("version: 1", f"version: {version}"),
                "agents.md", "market.prices", "market.prices",
            )
            revision_obj = session.seal(revision_draft.into_draft(administration))
            revision = g.PolicyRevision.from_opened(open_metadata(session, revision_obj, "policy_revision"))
            dag.admit(revision, lambda record, parent: record.writer == session.did)
            policy = dag.select(revision.id, "market.prices", lambda _: True)
            source = session.seal(
                g.GovernedDraft("market.prices", policy)
                .group("finance", {"symbol": "TEST", "last_price": 100})
                .group("audit", {"batch": "fixed"})
            )
            contract = g.ContractBinding(revision.id, "market.prices")
            artifacts = g.EvaluatorArtifactSet(revision.id, "a" * 64, "b" * 64, "c" * 64, "d" * 64)
            draft = g.DatasetEditionDraft(
                "market.prices", edition, source, ["finance"], [contract],
                [approved_use(), downstream_use()], "grant:approved", [artifacts],
            )
            record_obj = session.seal(draft.into_draft(administration))
            record = g.DatasetEdition.from_opened(open_metadata(session, record_obj, "dataset_edition"))
            catalog.admit(record, dag, lambda item: item.writer == session.did)
            selection = catalog.select("market.prices", edition, record.id, approved_use())
            entries.append((revision, source, record, selection))
        yield session, dag, catalog, entries


def receive(session, source, selection=None, *, use=None, decide=lambda _: True, groups=None):
    return session.receive(source.wire, **{
        "use": use or approved_use(), "groups": groups or ["finance"],
        "selection": selection, "decide": decide,
    })


def test_native_editions_pin_equal_values_to_distinct_sources_and_revisions(workflow):
    session, dag, catalog, entries = workflow
    (old_revision, old_source, old_record, old_selection), (new_revision, new_source, new_record, new_selection) = entries
    assert g.DatasetCatalog is tn._native.governed.DatasetCatalog
    assert g.DatasetSelection is tn._native.governed.DatasetSelection
    assert old_source.id != new_source.id
    assert old_revision.id != new_revision.id
    assert old_record.id != new_record.id
    old = receive(session, old_source, old_selection)
    new = receive(session, new_source, new_selection)
    assert old.data["last_price"] == new.data["last_price"] == 100
    assert old.dataset_bindings == [old_selection.binding]
    assert new.dataset_bindings == [new_selection.binding]
    assert old.dataset_bindings[0].contracts[0].revision_id == old_revision.id
    assert old_selection.record.object.wire == old_record.object.wire
    assert old_record.source_writer == session.did
    assert old_record.source_type == "market.prices"
    assert old_record.source_groups == ["finance"]
    assert old_record.evaluator_artifacts[0].wasm_sha256 == "c" * 64
    with pytest.raises(ValueError):
        catalog.admit(old_record, dag, lambda _: True)
    assert len(catalog) == 2
    # Accepting and opening the later edition does not replace the retained earlier edition.
    assert receive(session, old_source, old_selection).data["last_price"] == 100


def test_wrong_source_group_and_recombined_use_refuse_before_final_callback(workflow):
    session, _, catalog, entries = workflow
    _, old_source, old_record, old_selection = entries[0]
    _, new_source, _, _ = entries[1]
    called = []
    for source, use, groups in [
        (new_source, approved_use(), ["finance"]),
        (old_source, approved_use(), ["audit"]),
        (old_source, g.UseContext("analytics", "portfolio_analysis", "calculate"), ["finance"]),
    ]:
        with pytest.raises((ValueError, g.UseDenied)):
            receive(session, source, old_selection, use=use, groups=groups, decide=lambda ctx: called.append(ctx) or True)
    assert called == []
    with pytest.raises(g.UseDenied):
        catalog.select("market.prices", old_record.edition, old_record.id,
                       g.UseContext("analytics", "portfolio_analysis", "calculate"))
    with pytest.raises(ValueError):
        catalog.select("market.prices", "wrong", old_record.id, approved_use())
    with pytest.raises(TypeError):
        receive(session, old_source, old_selection.binding.fields)
    with pytest.raises(TypeError, match="use|purpose"):
        session.receive(old_source.wire, purpose="legacy", **{
            "use": approved_use(), "groups": ["finance"], "decide": lambda _: True,
        })


def test_accepted_values_have_no_arbitrary_constructor_and_return_detached_views(workflow):
    _, _, _, entries = workflow
    _, _, _, selection = entries[0]
    for cls in [g.DatasetSelection, g.DatasetEdition, g.DatasetBinding, g.AdmittedObject]:
        with pytest.raises(TypeError):
            cls()
    with pytest.raises(AttributeError):
        selection.source_object_id = "forged"
    fields = selection.binding.fields
    fields["edition"] = "forged"
    fields["contracts"].clear()
    assert selection.binding.edition == "close-2026-09-07"
    assert len(selection.binding.contracts) == 1
    with pytest.raises(ValueError):
        g.ContractBinding("latest", "market.prices")
    with pytest.raises(ValueError):
        g.EvaluatorArtifactSet("sha256:" + "a" * 64, "bad", "b" * 64, "c" * 64, "d" * 64)


def test_catalog_callbacks_are_atomic_propagate_errors_and_handle_reentry(workflow):
    _, dag, _, entries = workflow
    old = entries[0][2]
    new = entries[1][2]
    catalog = g.DatasetCatalog()
    for answer in [False, None, 1, "yes"]:
        with pytest.raises((g.UseDenied, TypeError)):
            catalog.admit(old, dag, lambda _, answer=answer: answer)
        assert len(catalog) == 0
    error = RuntimeError("catalog authority unavailable")

    def fails(_):
        raise error

    with pytest.raises(RuntimeError) as caught:
        catalog.admit(old, dag, fails)
    assert caught.value is error
    assert len(catalog) == 0

    def reenters(_):
        assert catalog.get(old.id) is None
        catalog.admit(new, dag, lambda _: True)
        return True

    with pytest.raises(RuntimeError, match="changed during"):
        catalog.admit(old, dag, reenters)
    assert len(catalog) == 1
    assert catalog.get(old.id) is None
    assert catalog.get(new.id).id == new.id
    catalog.admit(old, dag, lambda _: True)
    assert len(catalog) == 2


def test_copies_and_releases_keep_native_bindings_for_current_downstream_use(workflow):
    session, dag, catalog, entries = workflow
    _, source, _, selection = entries[0]
    _, second_source, _, second_selection = entries[1]
    original = receive(session, source, selection)
    sibling = original.copy()
    child = original.copy()
    child.include(receive(session, second_source, second_selection))
    child.data["last_price"] = 200
    assert sibling.data["last_price"] == original.data["last_price"] == 100
    assert len(child.dataset_bindings) == len(child.policies) == 2
    assert len(sibling.dataset_bindings) == len(sibling.policies) == 1
    released = child.release(**{
        "use": approved_use(), "to": "deepvest", "decide": lambda _: True,
        "object_type": "market.result",
    })
    opened = receive(session, released, use=downstream_use(), decide=lambda ctx: catalog.accepts(ctx, dag))
    assert opened.data["last_price"] == 200
    assert opened.dataset_bindings == child.dataset_bindings
    assert opened.sources[0].object_id == released.id
    release_context = session.governance(released).governance.fields["release_context"]
    assert release_context["application"] == "analytics"
    assert release_context["operation"] == "join_prices"
    with pytest.raises(g.UseDenied):
        receive(session, released, use=g.UseContext("unknown", "portfolio_analysis", "calculate"),
                decide=lambda ctx: catalog.accepts(ctx, dag))


def test_final_callback_error_preserves_exception_and_source(workflow):
    session, _, _, entries = workflow
    _, source, _, selection = entries[0]
    error = RuntimeError("policy evaluator failed")
    original_wire = source.wire

    def fails(_):
        raise error

    with pytest.raises(RuntimeError) as caught:
        receive(session, source, selection, decide=fails)
    assert caught.value is error
    assert source.wire == original_wire
    assert receive(session, source, selection).data["last_price"] == 100


@pytest.mark.parametrize("bound", [False, True])
def test_configured_receipt_keeps_exact_dataset_selection(workflow, bound):
    session, dag, catalog, entries = workflow
    _, source, _, selection = entries[0]
    _, other_source, _, other_selection = entries[1]
    calls = []
    def admit(context):
        calls.append(context)
        return True
    session.configure_receive(use=approved_use(), object_type="market.prices", groups=["finance"], decide=admit)
    if bound:
        session.configure_release(use=approved_use(), to="analytics", object_type="market.prices", decide=lambda _: True)
        work = session.workflow(receive="portfolio_analysis", release="portfolio_analysis")

    def receive_selected(source, selection):
        if bound:
            return work.receive(source, selection=selection)
        return session.receive(source, purpose="portfolio_analysis", selection=selection)

    received = receive_selected(source, selection)
    assert received.dataset_bindings == [selection.binding]
    assert len(calls) == 1
    with pytest.raises(ValueError):
        receive_selected(source, other_selection)
    assert len(calls) == 1
    policy = dag.select(entries[0][0].id, "market.prices", lambda _: True)
    created = session.create({"last_price": 42}, policy, group="finance")
    assert created.object_type == "market.prices"
    assert created.governance.revision_id == policy.revision_id


def test_derive_preserves_each_signed_edition_without_copying_its_groups(workflow):
    session, dag, catalog, entries = workflow
    a, b = [receive(session, obj, selection) for _, obj, _, selection in entries]
    ids = [a.snapshot.id, b.snapshot.id]
    before = (a.revision, b.revision)
    report = a.derive("market.result", {"difference": 0}, inputs=[b, a, b])
    assert report.inspect().groups == {"finance": {"difference": 0}}
    assert report.hidden_groups == [] and report.manifest is None
    assert report.history == [] and report.has_unreleased_changes
    assert report.dataset_bindings == a.dataset_bindings + b.dataset_bindings
    assert [p.revision_id for p in report.policies] == [e[0].id for e in entries]
    assert [s.object_id for s in report.sources] == ids
    with pytest.raises(ValueError, match="release"):
        report.forward()
    with pytest.raises(tn.UseDenied):
        report.release(use=approved_use(), to="deepvest", decide=lambda _: False)
    assert report.history == []
    result = report.release(
        use=approved_use(), to="deepvest",
        decide=lambda ctx: [s.object_id for s in ctx.sources] == ids,
    )
    assert not result.carried
    opened = receive(session, result, use=downstream_use(), decide=lambda ctx: catalog.accepts(ctx, dag))
    assert opened.inspect().groups == {"finance": {"difference": 0}}
    assert opened.dataset_bindings == a.dataset_bindings + b.dataset_bindings
    assert [s.object_id for s in opened.governance.sources] == ids
    assert (a.revision, b.revision) == before
    assert a.hidden_groups == b.hidden_groups == ["audit"]


def signed_model_output(data, kind, fields, inputs=()):
    result = data.derive(kind, fields, group="default", inputs=inputs)
    result.release(
        use=approved_use(), to="reports",
        decide=lambda ctx: ctx.destination == "reports" and ctx.object_type == kind,
    )
    return result


def _model_exchange(workflow, with_tool, carried, fields):
    client = pytest.importorskip("tn_llama_client")
    session, dag, catalog, entries = workflow
    _, source, record, selection = entries[0]
    data = receive(session, source, selection)
    ancestors = {source.id: session.governance(source)}
    if not carried:
        # Publish the selection so the resolver can verify the binding on the model input.
        data.restrict_destinations(["model", "reports"])
        source = data.release(use=approved_use(), to="model", decide=lambda ctx: ctx.writer == session.did)
        ancestors[source.id] = session.governance(source)
    request = client.build_model_request(source, "Explain the total.", approved_use(), destination="reports")
    digest = client.model_request_digest(request)
    tools = []
    if with_tool:
        tools.append(signed_model_output(data, "compliance.creation.logged", {
            "run_id": "test", "request_digest": digest, "tool_name": "log",
            "model_tool_call_id": "call1", "source_object_id": source.id,
            "source_writer": source.writer, "source_type": source.object_type,
            "selected_sections": ["finance"], "action": approved_use().operation,
        }))
    fields = {**fields, "request_digest": digest}
    report = signed_model_output(data, "report.generated", fields, tools).snapshot
    release = client.NativeModelRelease(
        "test", source.id, report.id, report, [], tuple(t.snapshot for t in tools),
    )
    reader = client.NativeOutputReader(
        session, expected_source=source, expected_writer=session.did, use=approved_use(),
        destination="reports", catalog=catalog, policy_dag=dag, release_use=approved_use(),
        decide=lambda ctx: ctx.writer == session.did, carried_policy=carried,
        expected_source_view=session.governance(source) if carried else None,
        source_edition_id=record.id if carried else None,
        resolve_ancestor=None if carried else ancestors.__getitem__,
        expected_tool_name="log", expected_tool_sections=["finance"],
        required_tools=["log"] if with_tool else [],
    )
    return reader, release, digest, selection


@pytest.mark.parametrize("with_tool", [False, True])
@pytest.mark.parametrize("carried", [False, True])
def test_model_reader_admits_only_the_expected_signed_dataset_result(workflow, with_tool, carried):
    client = pytest.importorskip("tn_llama_client")
    reader, release, digest, selection = _model_exchange(workflow, with_tool, carried, {"total": 100})
    entries = workflow[3]
    report = release.output_object
    opened = reader.open(release, expected_request_digest=digest if with_tool else None)
    assert opened.get("total") == 100 and opened.dataset_bindings == [selection.binding]
    assert opened.governance.allowed_destinations() == (None if carried else {"model", "reports"})
    with pytest.raises((ValueError, PermissionError), match="digest|evidence"):
        reader.open(release, expected_request_digest="sha256:" + "0" * 64)
    wrong = client.NativeModelRelease("test", entries[1][1].id, report.id, report, [])
    with pytest.raises(ValueError, match="identities"):
        reader.open(wrong)


def _openai_exchange(workflow, monkeypatch, *, with_tool=False):
    import json
    httpx = pytest.importorskip("httpx")
    pytest.importorskip("openai")
    pytest.importorskip("tn_llama_client")
    reader, release, _, _ = _model_exchange(
        workflow, with_tool, True, {"report_html": "The total is 100."},
    )
    calls = []
    reply = dict(
        protocol="tn.llama.release.v2", run_id=release.run_id, trace=[],
        source_object_id=release.source_object_id, output_object_id=release.output_object_id,
        output_object=release.output_object.wire, tool_objects=[t.wire for t in release.tool_objects],
    )

    def send(self, request):
        assert str(request.url) == "https://model.example/v1/tn/chat/completions"
        assert request.headers["authorization"] == "Bearer test-key"
        assert "X-Caller" not in request.headers
        calls.append(json.loads(request.content))
        return httpx.Response(200, json=reply)

    async def send_async(self, request):
        return send(self, request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send_async)
    config = dict(base_url="https://model.example/v1", api_key="test-key", model="local", reader=reader)
    return config, calls, reply


def _check_model_report(result, release):
    import json

    assert result.tn.snapshot.id == result.id == release["output_object_id"]
    assert result.tn.forward() == release["output_object"].encode()
    assert release["source_object_id"] in {s.object_id for s in result.tn.governance.sources}
    assert result.tn.policies
    assert "tn" not in result.model_dump()
    assert "tn" not in result.model_extra
    assert "_report" not in result.__dict__
    assert "tn" not in json.loads(result.model_dump_json())
    assert all(item is not result.tn for item in dict(result).values())
    for rendered in (repr(result), result.model_dump_json(), str(dict(result))):
        assert result.tn.get("request_digest") not in rendered
        assert result.tn.snapshot.envelope["default"]["ciphertext"] not in rendered
    with pytest.raises((AttributeError, ValueError)):
        result.tn = None


def test_openai_text_endpoints_verify_the_same_signed_request(workflow, monkeypatch):
    config, calls, reply = _openai_exchange(workflow, monkeypatch, with_tool=True)
    import openai
    from tn_llama_client.openai import OpenAI

    prompt = "Explain the total."
    with OpenAI(**config) as client:
        assert isinstance(client, openai.OpenAI)
        chat = client.chat.completions.create(
            model="local", messages=[{"role": "user", "content": prompt}], extra_headers={"X-Caller": "opaque"},
        )
        response = client.responses.create(model="local", input=prompt, store=False)
        raw = client.completions.with_raw_response.create(model="local", prompt=prompt)
        text = client.completions.create(model="local", prompt=prompt)
        for result in (chat, response, text):
            _check_model_report(result, reply)
        assert raw.parse().tn is raw.http_response.extensions["tn"]
        assert raw.http_response.extensions["tn"].snapshot.id == reply["output_object_id"]
        assert raw.parse().choices[0].text == response.output_text == "The total is 100."
        assert chat.choices[0].message.content == response.output_text
        assert chat.tn_output_object_id == response.tn_output_object_id == reply["output_object_id"]
        assert chat.id == response.id == reply["output_object_id"]
        assert chat.tn_source_object_id == config["reader"].expected_source.id
        chat.choices[0].message.content = "Edited answer"
        with pytest.raises(ValueError, match="text differs"):
            _ = chat.tn
        response.tn_source_object_id = "other"
        with pytest.raises(ValueError, match="source differs"):
            _ = response.tn
    assert len(calls) == 4 and all(body == calls[0] for body in calls)
    assert calls[0]["tn_object"] == config["reader"].expected_source.wire
    assert calls[0]["messages"] == [{"role": "user", "content": prompt}]


def test_openai_async_admits_text_without_tool_evidence(workflow, monkeypatch):
    import asyncio
    config, calls, reply = _openai_exchange(workflow, monkeypatch)
    from tn_llama_client.openai import AsyncOpenAI

    async def exercise():
        async with AsyncOpenAI(**config) as client:
            part = {"type": "input_text", "text": "Explain the total."}
            result = await client.responses.create(model="local", input=[{"type": "message", "role": "user", "content": [part]}])
            chat = await client.chat.completions.create(
                model="local", messages=[{"role": "user", "content": "Explain the total."}],
            )
            text = await client.completions.create(model="local", prompt=part["text"])
            for item in (chat, result, text):
                _check_model_report(item, reply)
            assert result.output_text == chat.choices[0].message.content == "The total is 100."

    asyncio.run(exercise())
    assert len(calls) == 3 and calls[0] == calls[1] == calls[2]


def test_openai_copies_and_modified_ids_do_not_claim_a_signed_reply(workflow, monkeypatch):
    import copy
    import pickle

    config, _, _ = _openai_exchange(workflow, monkeypatch)
    from tn_llama_client.openai import OpenAI

    with OpenAI(**config) as client:
        reply = client.with_options(timeout=20).responses.create(model="local", input="Explain the total.")
    packed = pickle.dumps(reply)
    assert reply.tn.get("request_digest").encode() not in packed
    for duplicate in (copy.copy(reply), copy.deepcopy(reply), pickle.loads(packed),
                      reply.model_copy(update={"id": "changed"})):
        with pytest.raises(ValueError, match="original reply"):
            _ = duplicate.tn
    assert reply.tn.snapshot.id == reply.id
    reply.id = "changed"
    with pytest.raises(ValueError, match="matching TN report"):
        _ = reply.tn


def test_openai_structured_parsers_cannot_drop_the_report(workflow, monkeypatch):
    config, calls, _ = _openai_exchange(workflow, monkeypatch)
    from tn_llama_client.openai import OpenAI

    with OpenAI(**config) as client:
        with pytest.raises(ValueError, match="create"):
            client.chat.completions.parse(
                model="local", messages=[{"role": "user", "content": "Explain the total."}],
            )
        with pytest.raises(ValueError, match="create"):
            client.responses.parse(model="local", input="Explain the total.")
    assert calls == []


def test_openai_concurrent_replies_keep_their_own_signed_reports(workflow, monkeypatch):
    import asyncio

    config, _, first = _openai_exchange(workflow, monkeypatch)
    import httpx
    from tn_llama_client.openai import AsyncOpenAI

    _, other, _, _ = _model_exchange(workflow, False, True, {"report_html": "A separate answer."})
    second = dict(first, output_object_id=other.output_object.id, output_object=other.output_object.wire)

    async def exercise():
        started = asyncio.Event()
        finish = asyncio.Event()

        async def send(_transport, request):
            if not started.is_set():
                started.set()
                await finish.wait()
                return httpx.Response(200, json=first)
            finish.set()
            return httpx.Response(200, json=second)

        monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
        async with AsyncOpenAI(**config) as client:
            async def ask():
                return await client.responses.create(model="local", input="Explain the total.")

            return await asyncio.wait_for(asyncio.gather(ask(), ask()), timeout=15)

    earlier, later = asyncio.run(exercise())
    assert earlier.tn.snapshot.id != later.tn.snapshot.id
    for result, release in ((earlier, first), (later, second)):
        _check_model_report(result, release)
        assert result.tn.get("report_html") == result.output_text


@pytest.mark.parametrize("fault", ["missing", "wrong_id", "invalid"])
def test_openai_requires_the_report_on_this_response(workflow, monkeypatch, fault):
    config, _, _ = _openai_exchange(workflow, monkeypatch)
    from tn_llama_client._openai_transport import Binding
    from tn_llama_client.openai import OpenAI

    original = Binding.admit

    def admit(self, *args):
        response = original(self, *args)
        if fault == "missing":
            response.extensions.clear()
        elif fault == "invalid":
            response.extensions["tn"] = object()
        else:
            import httpx
            body = dict(response.json(), id="unrelated")
            response = httpx.Response(200, json=body, extensions=response.extensions)
        return response

    monkeypatch.setattr(Binding, "admit", admit)
    with OpenAI(**config) as client, pytest.raises(ValueError, match="matching TN report"):
        client.responses.create(model="local", input="Explain the total.")


def test_openai_refuses_unsupported_requests_before_transport(workflow, monkeypatch):
    config, calls, _ = _openai_exchange(workflow, monkeypatch)
    from openai import BadRequestError
    from tn_llama_client.openai import OpenAI

    with OpenAI(**config) as client:
        with pytest.raises(ValueError, match="HTTPS"):
            OpenAI(**{**config, "base_url": "http://model.example"})
        for args in [
            {"model": "other", "input": "hello"}, {"model": "local", "input": "tn-ref:private"},
            {"model": "local", "input": "hello", "stream": True},
            {"model": "local", "input": "hello", "temperature": 0},
            {"model": "local", "input": "hello", "store": True},
        ]:
            with pytest.raises(BadRequestError):
                client.responses.create(**args)
        with pytest.raises(BadRequestError):
            client.chat.completions.create(model="local", messages=[{"role": "user", "content": "hello"}] * 2)
        with pytest.raises(BadRequestError):
            client.embeddings.create(model="local", input="hello")
    assert calls == []


@pytest.mark.parametrize("with_tool", [False, True])
def test_openai_rejects_substitution_and_denial_without_retry(workflow, monkeypatch, with_tool):
    config, calls, reply = _openai_exchange(workflow, monkeypatch, with_tool=with_tool)
    import openai
    from tn_llama_client.openai import OpenAI

    with OpenAI(**config) as client:
        with pytest.raises(openai.InternalServerError):
            client.responses.create(model="local", input="A different prompt.")
        config["reader"].decide = lambda _: False
        with pytest.raises(openai.PermissionDeniedError):
            client.responses.create(model="local", input="Explain the total.")
        config["reader"].decide = lambda _: True
        reply["source_object_id"] = "sha256:" + "0" * 64
        with pytest.raises(openai.InternalServerError):
            client.responses.create(model="local", input="Explain the total.")
    assert len(calls) == 3


def test_openai_example_reuses_one_recipient_and_preserves_the_report(workflow, monkeypatch):
    import runpy
    from pathlib import Path
    config, calls, reply = _openai_exchange(workflow, monkeypatch)
    monkeypatch.setenv("TN_LLAMA_URL", config["base_url"])
    monkeypatch.setenv("TN_LLAMA_KEY", config["api_key"])
    example = runpy.run_path(str(Path(__file__).parents[1] / "examples/model_chat.py"))
    reply["run_id"] = "untrusted-wrapper-id"
    with example["reporting_client"](config["reader"]) as client:
        assert example["explain_total"](client) == "The total is 100."
        assert example["explain_total_with_responses"](client) == "The total is 100."
        raw = client.responses.with_raw_response.create(model="portfolio", input="Explain the total.")
        report = raw.http_response.extensions["tn"]
        assert report.snapshot.id == raw.parse().id == reply["output_object_id"]
        assert report.get("report_html") == raw.parse().output_text
    assert len(calls) == 3


def test_openai_refuses_a_signed_report_missing_the_request_digest(workflow, monkeypatch):
    config, calls, reply = _openai_exchange(workflow, monkeypatch)
    import openai
    from tn_llama_client.openai import OpenAI

    session, _, _, entries = workflow
    _, source, _, selection = entries[0]
    data = receive(session, source, selection)
    report = signed_model_output(data, "report.generated", {"report_html": "Earlier answer."})
    reply.update(output_object=report.snapshot.wire, output_object_id=report.snapshot.id)
    with OpenAI(**config) as client, pytest.raises(openai.InternalServerError):
        client.responses.create(model="local", input="Explain the total.")
    assert len(calls) == 1


def test_openai_does_not_follow_server_redirects_or_retry_errors(workflow, monkeypatch):
    config, _, _ = _openai_exchange(workflow, monkeypatch)
    import httpx
    import openai
    from tn_llama_client.openai import OpenAI

    destinations = []
    responses = iter([307, 503])

    def reject(self, request):
        destinations.append(str(request.url))
        return httpx.Response(next(responses), headers={"Location": "https://other.example/"})

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", reject)
    with OpenAI(**config) as client:
        for status in [502, 503]:
            with pytest.raises(openai.InternalServerError) as error:
                client.responses.create(model="local", input="Explain the total.")
            assert error.value.status_code == status
    assert destinations == ["https://model.example/v1/tn/chat/completions"] * 2


def test_openai_uses_only_tn_connection_settings(workflow, monkeypatch):
    config, calls, _ = _openai_exchange(workflow, monkeypatch)
    from tn_llama_client.openai import OpenAI

    monkeypatch.setenv("OPENAI_BASE_URL", "https://other.example")
    monkeypatch.setenv("OPENAI_API_KEY", "unused")
    monkeypatch.delenv("TN_LLAMA_URL", raising=False)
    with pytest.raises(ValueError, match="TN_LLAMA_URL"):
        OpenAI(reader=config["reader"])
    monkeypatch.setenv("TN_LLAMA_URL", config["base_url"])
    monkeypatch.setenv("TN_LLAMA_KEY", config["api_key"])
    monkeypatch.setenv("TN_LLAMA_MODEL", config["model"])
    with OpenAI(reader=config["reader"]) as client:
        assert client.responses.create(model="local", input="Explain the total.").output_text
    assert len(calls) == 1


def test_openai_preserves_tn_denial_codes_without_server_bodies(workflow, monkeypatch):
    config, _, _ = _openai_exchange(workflow, monkeypatch)
    import httpx
    import openai
    from tn_llama_client.openai import OpenAI

    def deny(self, request):
        error = {"code": "tn_report_markup_invalid", "message": "private error details"}
        return httpx.Response(400, json={"error": error})

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", deny)
    with OpenAI(**config) as client, pytest.raises(openai.BadRequestError) as error:
        client.responses.create(model="local", input="Explain the total.")
    assert error.value.code == "tn_report_markup_invalid"
    assert "private error details" not in str(error.value)


def test_arithmetic_keeps_both_catalog_bindings_and_hides_audit_groups(workflow):
    session, dag, catalog, entries = workflow
    left, right = [receive(session, obj, selection) for _, obj, _, selection in entries]
    spread = left["last_price"] - right["last_price"]
    assert spread.dataset_bindings == left.dataset_bindings + right.dataset_bindings
    publication = session.release(
        {"spread": spread}, object_type="market.result", use=approved_use(), to="deepvest",
        decide=lambda ctx: [s.object_id for s in ctx.sources] == [left.snapshot.id, right.snapshot.id],
    )
    result = receive(session, publication, use=downstream_use(), decide=lambda ctx: catalog.accepts(ctx, dag))
    assert result.inspect().groups == {"finance": {"spread": 0}}
    assert result.hidden_groups == [] and not publication.carried
    assert result.dataset_bindings == spread.dataset_bindings
    assert [p.revision_id for p in result.policies] == [e[0].id for e in entries]
    assert [s.object_id for s in result.governance.sources] == [left.snapshot.id, right.snapshot.id]


def test_filtered_zero_preserves_each_edition(workflow):
    session, dag, catalog, entries = workflow
    enrolled = {source.id for _, source, _, _ in entries}
    session.configure_receive(
        use=approved_use(), groups=["finance"],
        decide=lambda ctx: ctx.writer == session.did and ctx.object.id in enrolled,
    )
    session.configure_release(
        use=approved_use(), to="deepvest", object_type="market.result",
        decide=lambda ctx: ctx.writer == session.did,
    )
    work = session.workflow(receive="portfolio_analysis", release="portfolio_analysis")
    prices = [work.receive(obj, selection=selection) for _, obj, _, selection in entries]
    result = work.release(lambda: sum(p.last_price for p in prices if p.last_price > 100))
    opened = receive(session, result, use=downstream_use(), decide=lambda ctx: catalog.accepts(ctx, dag))
    assert opened.get() == {"value": 0}
    assert opened.hidden_groups == [] and not result.carried
    assert opened.dataset_bindings == [entry[3].binding for entry in entries]
    assert [source.object_id for source in opened.governance.sources] == [entry[1].id for entry in entries]


def test_text_and_nested_results_keep_both_editions_of_the_same_symbol(workflow):
    session, dag, catalog, entries = workflow
    first, second = [receive(session, obj, selection) for _, obj, _, selection in entries]
    label = first.symbol.lower() + " / " + second.symbol.lower()
    expected = [entry[3].binding for entry in entries]
    assert label.dataset_bindings == expected
    publication = session.release(
        {"row": [label, first.last_price - second.last_price]},
        object_type="market.result", use=approved_use(), to="deepvest",
        decide=lambda ctx: [s.object_id for s in ctx.sources] == [first.snapshot.id, second.snapshot.id],
    )
    result = receive(session, publication, use=downstream_use(), decide=lambda ctx: catalog.accepts(ctx, dag))
    assert result.get() == {"row": ["test / test", 0]}
    assert result.dataset_bindings == expected
    assert [p.revision_id for p in result.policies] == [entry[0].id for entry in entries]
    assert not result.hidden_groups and not publication.carried


@pytest.mark.parametrize("fault", ["denied", "extra", "different_target", "unavailable"])
def test_projection_failure_prevents_plaintext_response(workflow, monkeypatch, fault):
    config, calls, _ = _openai_exchange(workflow, monkeypatch)
    import openai
    from tn.policy import Decision, OpaEvaluator, PolicyDenied
    from tn_llama_client import _openai_transport
    from tn_llama_client.openai import OpenAI

    def refuse(self, request):
        if fault == "unavailable":
            raise PolicyDenied("No decision")
        target = "text" if fault == "different_target" else "output_text"
        actions = [{"action": "verify_request_digest"},
                   {"action": "project", "source": "report_html", "target": target}]
        if fault == "extra":
            actions.append({"action": "store"})
        return Decision(fault != "denied", "projection", "test", tuple(actions))

    monkeypatch.setattr(OpaEvaluator, "decide", refuse)
    monkeypatch.setattr(_openai_transport, "_result", lambda *args: pytest.fail("Plaintext escaped"))
    with OpenAI(**config) as client, pytest.raises(openai.PermissionDeniedError) as error:
        client.responses.create(model="local", input="Explain the total.")
    assert error.value.code == "tn_admission_denied"
    assert "The total is 100." not in str(error.value)
    assert len(calls) == 1


def test_only_projection_metadata_enters_rego(workflow, monkeypatch):
    config, _, _ = _openai_exchange(workflow, monkeypatch, with_tool=True)
    import json
    from tn.policy import OpaEvaluator
    from tn_llama_client.openai import OpenAI

    requests = []
    original = OpaEvaluator.decide

    def capture(self, request):
        requests.append((self, request))
        return original(self, request)

    monkeypatch.setattr(OpaEvaluator, "decide", capture)
    with OpenAI(**config) as client:
        assert client.responses.create(model="local", input="Explain the total.").output_text == "The total is 100."
    (rules, request), = requests
    assert request["contracts"] and request["destination"] == "reports"
    assert "The total is 100." not in json.dumps(request)
    assert "Explain the total." not in json.dumps(request)
    limited = request["contracts"][0] | {"destinations": ["internal"]}
    for change in [
        {"destination": "logs"}, {"endpoint": "embeddings"}, {"contracts": []},
        {"contracts": [*request["contracts"], limited]}, {"expected_writer": "wrong"},
        {"use": request["use"] | {"purpose": "other"}},
    ]:
        assert original(rules, request | change).allow is False
