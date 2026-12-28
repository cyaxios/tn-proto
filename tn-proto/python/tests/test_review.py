"""Check source-level review findings without running the inspected program."""

import json
from textwrap import dedent

import pytest

from tn.review import main, review


def findings(source):
    return [(f.code, f.line, f.origin_line) for f in review(dedent(source).strip())]


def test_plaintext_follows_aliases_formatting_and_serialization():
    assert findings("""
        import json, tn
        def publish(work: tn.Workflow, wire):
            data = work.receive(wire)
            cents = data.get("balance")
            amount = f"{cents / 100:.2f}"
            payload = json.dumps({"amount": amount}).encode()
            queue.send(payload)
    """) == [("TN001", 7, 4)]


@pytest.mark.parametrize("read", [
    'row.data["amount"]', 'row.groups["default"]["amount"]',
    'row.inspect().groups["default"]["amount"]', 'row.get("amount")',
])
def test_typed_reads_and_branch_joins(read):
    assert findings(f"""
        from tn import DataObject as Record
        def deliver(row: Record, enabled):
            value = "pending"
            if enabled:
                value = {read}
            logger.info("value %s", value)
    """) == [("TN001", 6, 5)]


def test_custom_sink_and_augmented_container():
    calls = """
        sale = work.receive(wire)
        outgoing = []
        outgoing.append(sale.get("sale_id"))
        partner.export(outgoing)
    """
    assert review(dedent(calls)) == []
    result = review(dedent(calls), sinks=("partner.export",))
    assert len(result) == 1 and result[0].sink == "partner.export"


def test_reassignment_and_unchanged_signed_relay():
    assert findings("""
        data = work.receive(message)
        payload = data.get("id")
        payload = data.forward()
        partner.send(payload)
        reply = work.release({"cents": data.balance + 1})
        partner.send(bytes(reply))
        local = data.get("id")
        print(local)
    """) == []


def test_plaintext_next_to_a_signed_message_still_needs_review():
    assert findings("""
        data = work.receive(message)
        payload = {"wire": data.forward()}
        payload["account"] = data.get("account")
        requests.post(url, json=payload)
    """) == [("TN001", 4, 3)]


def test_extracted_values_in_direct_and_tracked_release():
    assert findings("""
        data = work.receive(message)
        amount = data.get("amount")
        work.release({"balance": amount})
        work.release(lambda: amount + data.fee)
        work.release(lambda: data.get("amount") + data.fee)
    """) == [("TN003", 3, 2), ("TN003", 4, 2)]


def test_external_flag_vs_tracked_condition():
    assert findings("""
        def report(work, balance, wire):
            flags = work.receive(wire)
            eligible = flags.get("eligible")
            def calculate():
                return balance.value if eligible else 0
            return work.release(calculate)
    """) == [("TN003", 6, 3)]


def test_side_effect_during_callback_precedes_publication():
    assert findings("""
        def total(row):
            fee = row.get("fee")
            requests.post(url, json={"fee": fee})
            return fee
        record = work.receive(wire)
        work.release(total, record)
    """) == [("TN001", 3, 2)]


def test_explicit_derive_and_local_computation():
    assert findings("""
        def total(row):
            return row.get("cents")
        first = work.receive(left)
        second = work.receive(right)
        amount = total(first) + total(second)
        report = first.derive(kind, {"total": amount}, inputs=[second])
        queue.send(bytes(work.release(report)))
    """) == []


def test_plaintext_across_a_helper_and_route_return():
    assert findings("""
        def payload(row):
            return {"value": row.get("value")}
        @app.get("/report")
        async def handler():
            return payload(work.receive(message))
    """) == [("TN001", 5, 2)]


def test_sensitive_data_does_not_belong_in_model_prompts():
    assert findings("""
        record = work.receive(message)
        prompt = "Explain " + record.get("balance")
        client.responses.create(input=prompt, model="portfolio")
    """) == [("TN001", 3, 2)]


def test_preselected_rows_and_unpublished_expressions():
    assert findings("""
        rows = [work.receive(message) for message in messages]
        eligible = [row for row in rows if row.get("eligible")]
        work.release(calculate, eligible)
        file.write(rows[0].balance * 2)
    """) == [("TN003", 3, 2), ("TN002", 4, 4)]


def test_unrelated_python_stays_out_of_scope():
    assert findings("""
        import tn
        data = channel.receive()
        settings = unrelated.create()
        logger.info(data.get("balance"), settings.get("key"))
        requests.post(url, json={"amount": 20})
    """) == []


def test_cli_reads_files_without_importing_or_printing_values(tmp_path, capsys):
    source = tmp_path / "handler.py"
    source.write_text('raise AssertionError()\nx = work.receive(b"tn_secret_payload")\nqueue.send(x.get("tn_secret_field"))\n')
    assert main([str(tmp_path), "--json"]) == 1
    output = capsys.readouterr().out
    assert "tn_secret_field" not in output and "tn_secret_payload" not in output
    finding, = json.loads(output)
    assert (finding["path"], finding["line"], finding["code"]) == (str(source), 3, "TN001")
    source.write_text("queue.send(work.receive(wire).forward())")
    assert main([str(source), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_bad_inputs_never_pass_as_clean(tmp_path, capsys):
    source = tmp_path / "bad.py"
    for path in [tmp_path, source]:
        with pytest.raises(SystemExit) as exc:
            main([str(path)])
        assert exc.value.code == 2
    source.write_text('secret = "do not print this')
    with pytest.raises(SystemExit) as exc:
        main([str(source)])
    assert exc.value.code == 2
    assert "do not print this" not in capsys.readouterr().err


def test_derive_flags_only_plain_reads_from_missing_parents():
    source = """
        left = work.receive(one)
        right = work.receive(two)
        third = work.receive(three)
        extra = right
        total = left.get("value") + extra.data["value"]
        result = left.derive(kind, {"value": total}, inputs=[third])
        queue.send(bytes(work.release(result)))
    """
    assert findings(source) == [("TN004", 6, 5)]
    assert findings(source.replace("[third]", "[right]")) == []


def test_signed_wire_and_detached_projection_have_different_destinations():
    assert findings("""
        accounts = [work.receive(wire) for wire in messages]
        signed = work.release(lambda: sum(a.balance for a in accounts if a.eligible))
        requests.post(url, data=bytes(signed))
        summary = work.receive(signed)
        amount = summary.get("value")
        requests.post(another_url, json={"value": amount})
    """) == [("TN001", 6, 5)]


def test_typed_parameter_inside_tracked_callback_is_allowed():
    assert findings("""
        import tn
        def calculate(row: tn.DataObject):
            return row.get("amount") + row.fee
        row = work.receive(message)
        wire = work.release(calculate, row)
        requests.post(url, data=wire.forward())
    """) == []


def test_opened_group_and_grouped_creation():
    assert findings("""
        import tn
        account = tn.Session.from_config(path)
        raw = account.open(admitted, ["default"]).groups["default"]
        queue.send(raw)
        account.create_obj_with_groups({"default": raw}, policy)
    """) == [("TN001", 4, 3), ("TN003", 5, 3)]


def test_indexed_records_state_and_metadata():
    assert findings("""
        import json
        rows = [work.receive(wire) for wire in messages]
        amount = rows[0].get("balance")
        work.release(lambda: amount)
        json.dump(rows[1].state.groups, stream)
        logger.info(rows[0].sources)
    """) == [("TN003", 4, 3), ("TN001", 5, 5)]


@pytest.mark.parametrize("edit", [
    'a.set("v", value)', 'a.data["v"] = value', 'a.groups["default"]["v"] = value',
    'a.data.update({"v": value})',
])
def test_plaintext_from_another_record_requires_inclusion(edit):
    source = f"""
        a = work.receive(left)
        b = work.receive(right)
        value = b.get("amount")
        {edit}
        work.release(a)
    """
    assert findings(source) == [("TN004", 4, 3)]
    assert findings(source.replace("value = b.", "a.include(b)\n        value = b.")) == []
    assert findings(source.replace("value = b.", "value = a.")) == []


def test_polars_file_export_tracks_table_separately_from_decision():
    assert findings("""
        import tn_polars
        decision, table = frame.evaluate_release(to="internal", use=use)
        logger.info(decision.allow)
        if decision.allow:
            table.write_parquet(path)
            table.to_dicts()[0].get("id")
    """) == [("TN001", 5, 2)]
