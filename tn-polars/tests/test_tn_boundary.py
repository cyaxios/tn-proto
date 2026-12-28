"""The TN-bound adapter admits before Polars and retains native working objects."""

import hashlib
import json
from types import SimpleNamespace

import polars as pl
import pytest
from tn import governed as g

from tn_polars.builder import GovernedPolars
from tn_polars import CompiledPolicy, Decision, PolicyDenied, governed_handoff
from tn_polars.build import build_opa_wasm
from tn_polars.opa import OpaWasmEvaluator


POLICY = """---
version: 1
schema: tn-agents-policy@v1
---
## market.rows
### instruction
Analyze the approved input.
### use_for
Portfolio research.
### do_not_use_for
Redistribution.
### consequences
Review.
### on_violation_or_error
Refuse.
"""

OPERATIONS = ["load", "select", "with_columns", "filter", "join", "rename", "drop",
              "sort", "head", "group_by", "aggregate", "release"]


class RecordingEvaluator:
    def __init__(self):
        self.inputs = []
        self.refuse = set()

    def decide(self, value):
        self.inputs.append(value)
        return Decision(value["operation"] not in self.refuse, "recorded policy refusal", "decision-test")


def _test_evaluator(tmp_path, name, columns, rows, policy, revision, release, real, operations):
    compiled = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1", "policy_ref": policy.policy_ref,
        "fields": {column: "confidential" if column in {"price", "hidden"} else "public" for column in columns},
        "release": {} if release is None else release,
    })
    compiled_bytes = json.dumps(compiled.to_dict()).encode()
    profile_bytes = json.dumps({"dtypes": {key: str(dtype) for key, dtype in pl.DataFrame(rows).schema.items()}}).encode()
    evaluator = RecordingEvaluator()
    wasm_bytes, data_bytes = b"recording-evaluator", b"{}"
    if real:
        wasm, data = build_opa_wasm(compiled, tmp_path / name, operations=operations)
        wasm_bytes, data_bytes = wasm.read_bytes(), data.read_bytes()
        evaluator = OpaWasmEvaluator.from_bytes(wasm_bytes, data_bytes)
    digest = lambda body: hashlib.sha256(body).hexdigest()
    artifacts = g.EvaluatorArtifactSet(revision.id, digest(compiled_bytes), digest(profile_bytes),
                                        digest(wasm_bytes), digest(data_bytes))
    return compiled, compiled_bytes, profile_bytes, evaluator, artifacts


def _admit_policy(session, name, admin, dag, open_group):
    revision_draft = g.PolicyRevisionDraft.from_markdown(session.did, POLICY, name,
                                                       "market.rows", name)
    revision_obj = session.seal(revision_draft.into_draft(admin))
    revision = g.PolicyRevision.from_opened(open_group(revision_obj, "policy_revision"))
    dag.admit(revision, lambda *_: True)
    policy = dag.select(revision.id, name, lambda _: True)
    return policy, revision


def _make_table(tmp_path, session, admin, dag, catalog, use, open_group, name, columns, *,
                real=False, operations=None, external_artifacts=True, release=None, unlisted_contract=False):
    policy, revision = _admit_policy(session, name, admin, dag, open_group)
    rows = [{key: values[index] for key, values in columns.items()} for index in range(len(next(iter(columns.values()))))]
    source = session.seal(g.GovernedDraft("market.rows", policy)
        .group("finance", {"rows": rows, "source_only": "do not release"})
        .group("pii", {"secret": "hidden"}))
    if unlisted_contract:
        extra_policy, _ = _admit_policy(session, name + "-additional", admin, dag, open_group)
        working = session.receive(source, use=use, groups=["finance"],
                                  decide=lambda _: True)
        working.attach(extra_policy, decide=lambda _: True)
        source = working.release(use=use, to="analytics", decide=lambda _: True)
    compiled, compiled_bytes, profile_bytes, evaluator, artifacts = _test_evaluator(
        tmp_path, name, columns, rows, policy, revision, release, real, operations)
    draft = g.DatasetEditionDraft(name, "v1", source, ["finance"],
        [g.ContractBinding(revision.id, name)], [use], "grant:approved",
        [artifacts] if external_artifacts else [])
    record_obj = session.seal(draft.into_draft(admin))
    record = g.DatasetEdition.from_opened(open_group(record_obj, "dataset_edition"))
    catalog.admit(record, dag, lambda _: True)
    selection = catalog.select(name, "v1", record.id, use)
    entry = SimpleNamespace(revision_id=revision.id, verified_artifacts=artifacts,
        policy=compiled, dtypes=None, compiled_policy_bytes=compiled_bytes,
        profile_bytes=profile_bytes, evaluator=lambda: evaluator)
    return SimpleNamespace(source=source, selection=selection,
        policies={revision.id: entry}, evaluator=evaluator, entry=entry)


@pytest.fixture
def setup(tmp_path):
    with g.Session(POLICY, groups=["finance", "pii", "result", "policy_revision", "dataset_edition"]) as session:
        dag, catalog = g.PolicyDag(), g.DatasetCatalog()
        use = g.UseContext("analytics", "portfolio_analysis", "calculate")
        admin = session.policy("market.rows")

        def open_group(obj, group):
            accepted = session.governance(obj).accept(
                use=use, groups=[group], decide=lambda ctx: ctx.writer == session.did,
            )
            return session.open(accepted, [group])

        def make(name, columns, **options):
            return _make_table(tmp_path, session, admin, dag, catalog, use, open_group,
                               name, columns, **options)

        def load(item, *, decide=lambda _: True):
            return GovernedPolars.load_from_tn(item.source.wire, session=session,
                use=use, selection=item.selection, policies=item.policies, decide=decide)

        yield SimpleNamespace(session=session, dag=dag, catalog=catalog, use=use,
                              make=make, load=load, open_group=open_group)


def test_native_load_requires_a_complete_use_before_loading_any_frame():
    with pytest.raises(TypeError, match="use"):
        GovernedPolars.load_from_tn("unopened", session=None, selection=None,
                                    policies={}, decide=lambda _: True)


def test_handoff_cannot_bypass_native_release(setup, tmp_path):
    item = setup.make("bound", {"symbol": ["A"]}, real=True, operations=OPERATIONS)
    frame = setup.load(item)
    frame.tn_governance["policy"] = frame.policy.policy_ref
    target = tmp_path / "unsigned.parquet"
    with pytest.raises(PolicyDenied, match="release_tn"):
        governed_handoff(frame, target, audience="internal")
    assert not target.exists()


def test_real_opa_release_cannot_add_unassigned_group(setup):
    item = setup.make("assigned", {"symbol": ["A"]}, real=True, operations=OPERATIONS)
    frame = setup.load(item)
    with pytest.raises(ValueError, match='writer requires cipher material for "unassigned"'):
        frame.release_tn(use=setup.use, to="internal", group="unassigned",
                         decide=lambda _: True)
    # A failed output must leave the original working object usable.
    output = frame.release_tn(use=setup.use, to="internal", decide=lambda _: True)
    assert setup.open_group(output, "finance").groups["finance"]["rows"] == [{"symbol": "A"}]


def test_real_opa_output_reader_cannot_open_unassigned_group(setup):
    item = setup.make("assigned-reader", {"symbol": ["A"]}, real=True, operations=OPERATIONS)
    output = setup.load(item).release_tn(use=setup.use, to="internal", decide=lambda _: True)
    reader = setup.session.reader(groups=["tn.agents", "result"])
    admitted = reader.governance(output).accept(
        use=setup.use, groups=["finance"], decide=lambda ctx: ctx.writer == setup.session.did,
    )
    with pytest.raises(g.NotEntitled):
        reader.open(admitted, ["finance"])


def test_denied_native_admission_never_constructs_a_dataframe(setup, monkeypatch):
    item = setup.make("prices", {"symbol": ["TEST"], "price": [100]})
    calls = []
    monkeypatch.setattr("tn_polars.tn_boundary.pl.DataFrame", lambda *_: calls.append(True))
    with pytest.raises(g.UseDenied):
        setup.load(item, decide=lambda _: False)
    assert calls == []


def test_missing_contributing_contract_is_refused_before_dataframe_construction(
        setup, monkeypatch):
    item = setup.make("incomplete-edition", {"symbol": ["TEST"], "price": [100]},
                      unlisted_contract=True)
    calls = []
    monkeypatch.setattr("tn_polars.tn_boundary.pl.DataFrame", lambda *_: calls.append(True))
    with pytest.raises(ValueError, match="complete contract"):
        setup.load(item)
    assert calls == []


@pytest.mark.parametrize("provide_unsigned_evaluator", [False, True])
def test_native_callback_edition_cannot_open_in_polars_without_signed_artifacts(
        setup, monkeypatch, provide_unsigned_evaluator):
    item = setup.make("native-callbacks", {"symbol": ["TEST"], "price": [100]},
                      external_artifacts=False)
    assert len(item.selection.record.contracts) == 1
    assert item.selection.record.evaluator_artifacts == []
    calls = []

    def forbidden(step):
        calls.append(step)
        pytest.fail(f"Unsigned external evaluation must be refused before {step}")

    session = SimpleNamespace(receive=lambda *_args, **_kwargs: forbidden("receive"))
    item.entry.evaluator = lambda: forbidden("evaluator loading")
    monkeypatch.setattr("tn_polars.tn_boundary.pl.DataFrame", lambda *_: forbidden("DataFrame"))
    with pytest.raises(PolicyDenied, match="Every selected contract needs exactly one verified evaluator"):
        GovernedPolars.load_from_tn(item.source.wire, session=session, use=setup.use,
            selection=item.selection, policies=item.policies if provide_unsigned_evaluator else {},
            decide=lambda _: forbidden("application decision"))
    assert calls == []


def test_join_carries_both_native_policies_and_namespaces_same_named_columns(setup):
    left = setup.make("left", {"symbol": ["A", "B"], "price": [10, 20]})
    right = setup.make("right", {"symbol": ["A", "B"], "price": [30, 40], "hidden": [1, 2]})
    joined = setup.load(left).join(setup.load(right).filter(pl.col("hidden") > 0).drop("hidden"), on="symbol")
    assert len(joined.tn_object.policies) == len(joined.tn_object.dataset_bindings) == 2
    assert joined.sources["price"] == {left.source.id + "::price"}
    assert joined.sources["price_right"] == {right.source.id + "::price"}
    assert right.source.id + "::hidden" in joined.row_sources
    projected = joined.drop("symbol").select("price_right")
    wire = projected.release_tn(to="internal", decide=lambda _: True, group="result", **{"use": setup.use})
    assert wire.group_names == ["result", "tn.agents"]
    opened = setup.open_group(wire, "result")
    assert set(opened.groups["result"]) == {"rows", "tn_polars_lineage"}
    assert opened.groups["result"]["rows"] == [{"price_right": 30}, {"price_right": 40}]
    lineage = opened.groups["result"]["tn_polars_lineage"]
    assert left.source.id + "::symbol" in lineage["row_selection_sources"]
    assert right.source.id + "::hidden" in lineage["row_selection_sources"]
    assert len(opened.governance.dataset_bindings) == len(opened.governance.policies) == 2
    assert {parent.object_id for parent in opened.governance.sources} == {left.source.id, right.source.id}
    assert any(value["operation"] == "join" for value in left.evaluator.inputs)
    assert any(value["operation"] == "join" for value in right.evaluator.inputs)


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize("operation", ["join", "release"])
def test_either_contributing_evaluator_can_refuse_join_or_release(setup, side, operation):
    left = setup.make("left", {"symbol": ["A"], "price": [10]})
    right = setup.make("right", {"symbol": ["A"], "quantity": [2]})
    frames = setup.load(left), setup.load(right)
    if operation == "join":
        locals()[side].evaluator.refuse.add(operation)
        with pytest.raises(PolicyDenied, match="refused join"):
            frames[0].join(frames[1], on="symbol")
    else:
        joined = frames[0].join(frames[1], on="symbol")
        locals()[side].evaluator.refuse.add(operation)
        with pytest.raises(PolicyDenied, match="refused release"):
            joined.release_tn(to="internal", decide=lambda _: True, **{"use": setup.use})
    assert len(frames[0].tn_object.policies) == 1
    assert len(frames[1].tn_object.policies) == 1


def test_children_grouping_and_refused_release_keep_independent_native_state(setup):
    left = setup.make("left", {"symbol": ["A", "A"], "price": [10, 20]})
    right = setup.make("right", {"symbol": ["A"], "quantity": [2]})
    original = setup.load(left)
    sibling = original.select("symbol")
    child = original.join(setup.load(right), on="symbol").group_by("symbol").agg(pl.col("price").sum()).drop("symbol")
    assert len(child.tn_object.policies) == 2
    assert len(sibling.tn_object.policies) == 1
    assert original.sources["price"] == {left.source.id + "::price"}
    assert left.source.id + "::symbol" in child.row_sources
    before = child.tn_object.snapshot.wire
    with pytest.raises(g.UseDenied):
        child.release_tn(to="internal", decide=lambda _: False, **{"use": setup.use})
    assert child.tn_object.snapshot.wire == before
    assert "source_only" in child.tn_object.groups["finance"]
    assert child.tn_object.hidden_groups == ["pii"]


def test_real_opa_operations_are_opt_in_and_hidden_row_influence_still_refuses_public_release(setup):
    legacy = setup.make("legacy", {"symbol": ["A"], "hidden": [1]}, real=True)
    with pytest.raises(PolicyDenied, match="operation is not enabled"):
        setup.load(legacy)
    native = setup.make("native", {"symbol": ["A"], "hidden": [1]}, real=True, operations=OPERATIONS)
    frame = setup.load(native).filter(pl.col("hidden") > 0).select("symbol")
    with pytest.raises(PolicyDenied, match="row-selection"):
        frame.release_tn(to="public", decide=lambda _: True, **{"use": setup.use})
    assert frame.release_tn(to="internal", decide=lambda _: True, **{"use": setup.use}).writer == setup.session.did


def test_changed_artifact_snapshot_cannot_reclassify_a_source(setup):
    item = setup.make("prices", {"symbol": ["A"], "price": [100]})
    item.entry.compiled_policy_bytes = item.entry.compiled_policy_bytes.replace(b"confidential", b"public")
    with pytest.raises(PolicyDenied, match="bytes differ"):
        setup.load(item)


@pytest.mark.parametrize("how", ["inner", "left", "right", "full", "semi", "anti"])
def test_supported_join_modes_retain_classification_and_both_key_influences(setup, how):
    left = setup.make("left", {"symbol": ["A", "B"], "price": [10, 20]})
    right = setup.make("right", {"symbol": ["B", "C"], "price": [30, 40]})
    joined = setup.load(left).join(setup.load(right), on="symbol", how=how)
    assert set(joined.sources) == set(joined.frame.collect().columns)
    assert joined.sources["price"] == {left.source.id + "::price"}
    if how not in {"semi", "anti"}:
        assert joined.sources["price_right"] == {right.source.id + "::price"}
    assert {left.source.id + "::symbol", right.source.id + "::symbol"} <= joined.row_sources
    assert len(joined.tn_object.policies) == 2


def test_release_rejects_collision_with_signed_lineage_field(setup):
    frame = setup.load(setup.make("prices", {"symbol": ["A"], "price": [100]}))
    with pytest.raises(PolicyDenied, match="reserved"):
        frame.release_tn(use=setup.use, to="internal", decide=lambda _: True,
                         rows_field="tn_polars_lineage")


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize("allow,minimum", [(False, 1), (True, 3)])
def test_real_opa_each_native_policy_receives_distinct_source_group_support(setup, side, allow, minimum):
    def rules(which):
        return {"public": {"allow_aggregates": allow if which == side else True,
                           "min_group_size": minimum if which == side else 1}}
    left = setup.make("left", {"g": ["a", "a"], "x": [1, 2]}, real=True,
                      operations=OPERATIONS, release=rules("left"))
    right = setup.make("right", {"g": ["a", "a"], "y": [3, 4]}, real=True,
                       operations=OPERATIONS, release=rules("right"))
    joined = setup.load(left).join(setup.load(right), on="g")
    calls = []
    with pytest.raises(PolicyDenied, match="aggregate"):
        joined.group_by("g").agg(pl.col("x").sum(), pl.col("y").mean()).release_tn(
            use=setup.use, to="public", decide=lambda _: calls.append(True) or True)
    assert calls == []


def test_real_opa_native_aggregate_passes_and_keeps_both_contracts(setup):
    rules = {"public": {"allow_aggregates": True, "min_group_size": 2}}
    left = setup.make("left", {"g": ["a", "a"], "x": [1, 2]}, real=True,
                      operations=OPERATIONS, release=rules)
    right = setup.make("right", {"g": ["a", "a"], "y": [3, 4]}, real=True,
                       operations=OPERATIONS, release=rules)
    grouped = setup.load(left).join(setup.load(right), on="g").group_by("g").agg(pl.col("x").sum())
    output = grouped.with_columns((pl.col("x") * 2).alias("total")).select("total").release_tn(
        use=setup.use, to="public", decide=lambda _: True)
    opened = setup.open_group(output, "finance")
    assert opened.groups["finance"]["rows"] == [{"total": 12}]
    assert len(opened.governance.policies) == len(opened.governance.dataset_bindings) == 2


def test_ordered_groups_keep_their_signed_selection_key(setup):
    item = setup.make("ordered", {"sector": ["B", "A", "B"], "price": [10, 5, 20]},
                      real=True, operations=OPERATIONS)
    totals = setup.load(item).group_by("sector", maintain_order=True).agg(pl.col("price").sum())
    output = totals.release_tn(use=setup.use, to="internal", group="result",
                               decide=lambda ctx: ctx.writer == setup.session.did)
    result = setup.open_group(output, "result").groups["result"]
    assert result["rows"] == [{"sector": "B", "price": 30}, {"sector": "A", "price": 5}]
    assert result["tn_polars_lineage"]["row_selection_sources"] == [item.source.id + "::sector"]


def test_calendar_year_preserves_distinct_group_sizes(setup):
    rule = {"public": {"allow_aggregates": True, "min_group_size": 2}}
    item = setup.make("calendar", {
        "day": ["1990-01-01", "1980-01-01", "1980-02-01"], "x": [1, 4, 5],
    }, real=True, operations=OPERATIONS, release=rule)
    rows = setup.load(item).with_columns(pl.col("day").cast(pl.Date))
    year = pl.col("day").dt.year()
    grouped = rows.group_by(year.alias("year"), maintain_order=True).agg(pl.col("x").sum())
    with pytest.raises(PolicyDenied, match="too few distinct"):
        grouped.release_tn(use=setup.use, to="public", decide=lambda _: True)
    total = rows.filter(year < 1990).select(pl.col("x").sum())
    report = total.release_tn(use=setup.use, to="public", decide=lambda _: True)
    assert setup.open_group(report, "finance").groups["finance"]["rows"] == [{"x": 9}]
