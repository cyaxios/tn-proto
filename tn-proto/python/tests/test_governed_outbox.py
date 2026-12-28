"""A small enterprise consumer exercises mutable release at a real SQLite commit."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest
import tn


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "governed_outbox.py"
spec = importlib.util.spec_from_file_location("governed_outbox_example", EXAMPLE)
example = importlib.util.module_from_spec(spec)
spec.loader.exec_module(example)


@pytest.fixture
def session():
    with tn.Session(example.POLICY) as value:
        yield value


def source(session, sale_id="sale-1", amount=10):
    return session.create(
        {"sale_id": sale_id, "amount": amount},
        session.policy("finance.sale"),
        object_type="finance.sale",
    ).snapshot


def service(session, path):
    return example.CreditService(session, path, session.did, session.policy("finance.sale"))


def test_committed_reply_is_reused_after_service_restart(session, tmp_path):
    request = source(session)
    path = tmp_path / "credits.sqlite"
    with service(session, path) as receiver:
        reply = receiver.apply(request)
        assert receiver.apply(request) == reply
        assert receiver.db.execute("SELECT COUNT(*) FROM effects").fetchone()[0] == 1
    with service(session, path) as restarted:
        assert restarted.apply(request) == reply
        assert restarted.db.execute("SELECT wire FROM outbox").fetchone()[0] == reply
    received = session.receive(reply, use=tn.UseContext("tests", "inspect", "inspect"), decide=lambda c: True)
    assert received.data == {"sale_id": "sale-1", "credited": 10}
    assert received.governance.sources[0].references(request)


def test_failed_commit_rolls_back_inbox_effect_and_released_outbox(session, tmp_path):
    request = source(session)
    with service(session, tmp_path / "credits.sqlite") as receiver:

        def fail():
            raise RuntimeError("simulated pre-commit failure")

        with pytest.raises(RuntimeError, match="pre-commit"):
            receiver.apply(request, before_commit=fail)
        for table in ("inbox", "effects", "outbox"):
            assert receiver.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert receiver.apply(request)
        assert receiver.db.execute("SELECT credited FROM effects").fetchone()[0] == 10


def test_new_object_for_existing_business_id_follows_conflict_rule(session, tmp_path):
    first, conflicting = source(session), source(session, amount=50)
    assert first.id != conflicting.id
    with service(session, tmp_path / "credits.sqlite") as receiver:
        reply = receiver.apply(first)
        with pytest.raises(ValueError, match="sale ID"):
            receiver.apply(conflicting)
        assert receiver.apply(first) == reply
        assert receiver.db.execute("SELECT credited FROM effects").fetchone()[0] == 10
        assert receiver.db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0] == 1


def empty_ledger(receiver):
    for table in ("inbox", "effects", "outbox"):
        assert receiver.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)


def test_matching_contract_without_sqlite_grant_never_sends_sale_id(tmp_path):
    restricted = example.POLICY.replace(
        "Duplicate credits or personal disclosure.",
        "Never pass the sale ID to SQLite or store the sale ID or amount in plaintext.",
    )
    queries = []
    with tn.Session(restricted) as account, service(account, tmp_path / "sales.sqlite") as receiver:
        receiver.db.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="lookup"):
            receiver.apply(source(account))
        assert queries == []
        empty_ledger(receiver)


def test_lookup_only_grant_allows_replay_and_refuses_new_credit(tmp_path, session, monkeypatch):
    lookup = tmp_path / "lookup.rego"
    lookup.write_text("""
package tn.settlement
import rego.v1
decision := {"allow": input.operation == "lookup", "actions": []}
""", encoding="utf-8")
    with service(session, tmp_path / "sales.sqlite") as receiver:
        original = source(session)
        receipt = receiver.apply(original)
        monkeypatch.setattr(example, "RULES", lookup)
        assert receiver.apply(original) == receipt
        queries = []
        receiver.db.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="insert"):
            receiver.apply(source(session, sale_id="sale-2"))
        assert any("WHERE sale_id" in query for query in queries)
        assert not any("INSERT" in query for query in queries)
        assert receiver.db.execute("SELECT COUNT(*) FROM effects").fetchone() == (1,)


def test_reconciliation_checks_stored_amount_before_commit(session, tmp_path):
    with service(session, tmp_path / "sales.sqlite") as receiver:
        def change_credit():
            receiver.db.execute("UPDATE effects SET credited = credited + 1")

        with pytest.raises(tn.UseDenied, match="differs"):
            receiver.apply(source(session), before_commit=change_credit)
        empty_ledger(receiver)


def test_opa_receives_the_verified_policy_and_field_mapping_only(session, tmp_path, monkeypatch):
    requests = []
    run = subprocess.run

    def observe(*args, **kwargs):
        requests.append(json.loads(kwargs["input"]))
        return run(*args, **kwargs)

    monkeypatch.setattr(example.subprocess, "run", observe)
    with service(session, tmp_path / "sales.sqlite") as receiver:
        receiver.apply(source(session, sale_id="confidential-id", amount=123456))
    common = {
        "policy": session.policy("finance.sale").policy_ref,
        "application": "settlement", "purpose": "settle", "destination": "sqlite:local-settlement/effects",
    }
    assert requests == [
        {**common, "operation": "lookup", "columns": {"sale_id": "sale_id"}},
        {**common, "operation": "insert", "columns": {"sale_id": "sale_id", "amount": "credited"}},
    ]


@pytest.mark.parametrize("change", [
    {"destination": "sqlite:external/effects"}, {"application": "sales"}, {"purpose": "analytics"},
    {"columns": {"sale_id": "sale_id", "amount": "credited", "email": "email"}},
    {"columns": {"sale_id": "sale_id", "amount": "amount"}}, {"operation": "lookup"},
])
def test_rego_limits_the_sqlite_grant(session, change):
    request = {
        "policy": session.policy("finance.sale").policy_ref, "application": "settlement",
        "destination": "sqlite:local-settlement/effects", "purpose": "settle", "operation": "insert",
        "columns": {"sale_id": "sale_id", "amount": "credited"},
    }
    assert example.evaluate(request | change) == {"allow": False, "actions": []}


def test_missing_opa_stops_before_sqlite(session, tmp_path, monkeypatch):
    monkeypatch.setenv("TN_OPA", str(tmp_path / "missing-opa"))
    queries = []
    with service(session, tmp_path / "sales.sqlite") as receiver:
        receiver.db.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="OPA"):
            receiver.apply(source(session))
        assert queries == []


@pytest.mark.parametrize("output", [
    b"invalid", b"[]", b"[true]", b'[{"allow":true},{"allow":true}]',
    b'[{"allow":1,"actions":[]}]', b'[{"allow":true}]', b'[{"allow":true,"actions":["notify"]}]',
])
def test_malformed_lookup_results_fail_closed(session, tmp_path, monkeypatch, output):
    def respond(*args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=output)

    monkeypatch.setenv("TN_OPA", "opa")
    monkeypatch.setattr(example.subprocess, "run", respond)
    with service(session, tmp_path / "sales.sqlite") as receiver:
        with pytest.raises(tn.UseDenied):
            receiver.apply(source(session))
        empty_ledger(receiver)


@pytest.mark.parametrize("actions", [[], ["archive"], ["reconcile_credit", "notify"]])
def test_missing_or_unsupported_insert_actions_prevent_all_writes(session, tmp_path, monkeypatch, actions):
    def decide(request):
        return {"allow": True, "actions": actions if request["operation"] == "insert" else []}

    monkeypatch.setattr(example, "evaluate", decide)
    with service(session, tmp_path / "sales.sqlite") as receiver:
        queries = []
        receiver.db.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="insert"):
            receiver.apply(source(session))
        assert not any("INSERT" in query for query in queries)
        empty_ledger(receiver)
