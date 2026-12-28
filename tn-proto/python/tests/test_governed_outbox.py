"""A small enterprise consumer exercises mutable release at a real SQLite commit."""

import importlib.util
import hashlib
import sqlite3
import subprocess
from pathlib import Path

import pytest
import tn
from tn.opa_build import compile_opa
from tn.policy import Decision, OpaEvaluator, PolicyDenied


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
    return example.open_ledger(session, path, session.did, session.policy("finance.sale"))


def test_committed_reply_is_reused_after_service_restart(session, tmp_path):
    request = source(session)
    path = tmp_path / "credits.sqlite"
    with service(session, path) as receiver:
        reply = receiver.apply(bytes(request))
        assert receiver.apply(request) == reply
        assert receiver.connection.execute("SELECT COUNT(*) FROM effects").fetchone()[0] == 1
    with service(session, path) as restarted:
        assert restarted.apply(request) == reply
        assert restarted.connection.execute("SELECT wire FROM outbox").fetchone()[0] == reply
    received = session.receive(reply, use=tn.UseContext("tests", "inspect", "inspect"), decide=lambda c: True)
    assert received.data == {"sale_id": "sale-1", "credited": 10}
    assert received.governance.sources[0].references(request)


def test_failed_commit_rolls_back_inbox_effect_and_released_outbox(session, tmp_path):
    request = source(session)
    with service(session, tmp_path / "credits.sqlite") as receiver:

        receiver.connection.execute("""
            CREATE TRIGGER stop_commit AFTER INSERT ON outbox BEGIN
                SELECT RAISE(ABORT, 'simulated pre-commit failure');
            END
        """)
        with pytest.raises(sqlite3.IntegrityError, match="pre-commit"):
            receiver.apply(request)
        receiver.connection.execute("DROP TRIGGER stop_commit")
        for table in ("inbox", "effects", "outbox"):
            assert receiver.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert receiver.apply(request)
        assert receiver.connection.execute("SELECT credited FROM effects").fetchone()[0] == 10


def test_new_object_for_existing_business_id_follows_conflict_rule(session, tmp_path):
    first, conflicting = source(session), source(session, amount=50)
    assert first.id != conflicting.id
    with service(session, tmp_path / "credits.sqlite") as receiver:
        reply = receiver.apply(first)
        with pytest.raises(ValueError, match="Business key"):
            receiver.apply(conflicting)
        assert receiver.apply(first) == reply
        assert receiver.connection.execute("SELECT credited FROM effects").fetchone()[0] == 10
        assert receiver.connection.execute("SELECT COUNT(*) FROM inbox").fetchone()[0] == 1


def empty_ledger(receiver):
    for table in ("inbox", "effects", "outbox"):
        assert receiver.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)


def test_matching_contract_without_sqlite_grant_never_sends_sale_id(tmp_path):
    restricted = example.POLICY.replace(
        "Duplicate credits or personal disclosure.",
        "Never pass the sale ID to SQLite or store the sale ID or amount in plaintext.",
    )
    queries = []
    with tn.Session(restricted) as account, service(account, tmp_path / "sales.sqlite") as receiver:
        receiver.connection.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="lookup"):
            receiver.apply(source(account))
        assert queries == []
        empty_ledger(receiver)


def compile_policy(tmp_path, rules):
    source = tmp_path / "governed_outbox.rego"
    source.write_text(rules, encoding="utf-8")
    return compile_opa(source, "tn/settlement/decision")


def test_lookup_only_grant_allows_replay_and_refuses_new_credit(tmp_path, session, monkeypatch):
    path = tmp_path / "sales.sqlite"
    original = source(session)
    with service(session, path) as receiver:
        receipt = receiver.apply(original)
    raw = compile_policy(tmp_path, """
package tn.settlement
import rego.v1
decision := {"allow": input.operation == "lookup", "reason": "read only", "actions": []}
""")
    module = tmp_path / "lookup.wasm"
    module.write_bytes(raw)
    monkeypatch.setattr(example, "RULES", module)
    monkeypatch.setattr(example, "RULES_SHA256", hashlib.sha256(raw).hexdigest())
    with service(session, path) as receiver:
        assert receiver.apply(original) == receipt
        queries = []
        receiver.connection.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="insert"):
            receiver.apply(source(session, sale_id="sale-2"))
        assert any("WHERE" in query and "sale_id" in query for query in queries)
        assert not any("INSERT" in query for query in queries)
        assert receiver.connection.execute("SELECT COUNT(*) FROM effects").fetchone() == (1,)


@pytest.mark.parametrize("mutation", [
    "UPDATE effects SET credited = credited + 1",
    "UPDATE inbox SET wire = X'00'",
    "UPDATE outbox SET wire = X'00'",
    "UPDATE outbox SET sent = 1",
])
def test_reconciliation_checks_every_stored_record_before_commit(session, tmp_path, mutation):
    with service(session, tmp_path / "sales.sqlite") as receiver:
        receiver.connection.execute(f"""
            CREATE TRIGGER alter_record AFTER INSERT ON outbox BEGIN
                {mutation};
            END
        """)
        with pytest.raises(tn.UseDenied, match="differs"):
            receiver.apply(source(session))
        empty_ledger(receiver)


def test_opa_receives_only_identity_use_and_columns(session, tmp_path, monkeypatch):
    requests = []
    decide = OpaEvaluator.decide

    def observe(self, request):
        requests.append(request)
        return decide(self, request)

    monkeypatch.setattr(OpaEvaluator, "decide", observe)
    with service(session, tmp_path / "sales.sqlite") as receiver:
        receiver.apply(source(session, sale_id="confidential-id", amount=123456))
    common = {
        "policy": session.policy("finance.sale").policy_ref, "revision": None, "authority": session.did,
        "application": "settlement", "purpose": "settle", "destination": "sqlite:local-settlement/effects",
    }
    assert requests == [
        {**common, "operation": "lookup", "columns": {"sale_id": "sale_id"}},
        {**common, "operation": "insert", "columns": {"sale_id": "sale_id", "amount": "credited"}},
    ]


def test_compiled_policy_agrees_with_shipped_module(tmp_path, session):
    raw = compile_policy(tmp_path, EXAMPLE.with_suffix(".rego").read_text(encoding="utf-8"))
    compiled = OpaEvaluator.from_bytes(raw)
    shipped = OpaEvaluator.from_file(
        example.RULES, sha256=example.RULES_SHA256, entrypoint="tn/settlement/decision",
    )
    base = {
        "policy": session.policy("finance.sale").policy_ref, "application": "settlement",
        "destination": "sqlite:local-settlement/effects", "purpose": "settle", "operation": "insert",
        "columns": {"sale_id": "sale_id", "amount": "credited"},
    }
    for request in [base, base | {"operation": "lookup", "columns": {"sale_id": "sale_id"}}]:
        assert shipped.decide(request) == compiled.decide(request)
        assert shipped.decide(request).allow
    for change in [
        {"destination": "sqlite:external/effects"}, {"application": "sales"}, {"purpose": "analytics"},
        {"columns": {"sale_id": "sale_id", "amount": "credited", "email": "email"}},
        {"columns": {"sale_id": "sale_id", "amount": "amount"}}, {"operation": "lookup"},
        {"policy": "unknown"},
    ]:
        assert shipped.decide(base | change) == compiled.decide(base | change)
        assert not shipped.decide(base | change).allow


def test_embedded_opa_requires_no_subprocess_or_path(session, tmp_path, monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("Unexpected subprocess")

    monkeypatch.setattr(subprocess, "Popen", reject)
    for name in ("TN_OPA", "TN_POLARS_OPA", "PATH"):
        monkeypatch.setenv(name, "")
    with service(session, tmp_path / "sales.sqlite") as receiver:
        assert receiver.apply(source(session))


def test_untrusted_policy_cannot_open_ledger(session, tmp_path, monkeypatch):
    path = tmp_path / "sales.sqlite"
    monkeypatch.setattr(example, "RULES_SHA256", "0" * 64)
    with pytest.raises(PolicyDenied, match="digest"):
        service(session, path)
    assert not path.exists()


def test_evaluation_error_never_sends_plaintext(session, tmp_path, monkeypatch):
    def fail(*args):
        raise PolicyDenied("evaluation failed")

    monkeypatch.setattr(OpaEvaluator, "decide", fail)
    with service(session, tmp_path / "sales.sqlite") as receiver:
        queries = []
        receiver.connection.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied):
            receiver.apply(source(session))
        assert queries == []
        empty_ledger(receiver)


@pytest.mark.parametrize("actions", [
    (), ({"action": "archive"},), ({"action": "verify_stored_fields"}, {"action": "notify"}),
    ({"action": "verify_stored_fields", "except": "credited"},),
])
def test_missing_or_unsupported_insert_actions_prevent_all_writes(session, tmp_path, monkeypatch, actions):
    def decide(self, request):
        return Decision(True, "test", "1", actions if request["operation"] == "insert" else ())

    monkeypatch.setattr(OpaEvaluator, "decide", decide)
    with service(session, tmp_path / "sales.sqlite") as receiver:
        queries = []
        receiver.connection.set_trace_callback(queries.append)
        with pytest.raises(tn.UseDenied, match="insert"):
            receiver.apply(source(session))
        assert not any("INSERT" in query for query in queries)
        empty_ledger(receiver)


@pytest.mark.parametrize("amount", [True, -10, 0, 1.5])
def test_invalid_amount_never_reaches_storage(session, tmp_path, amount):
    with service(session, tmp_path / "sales.sqlite") as receiver:
        with pytest.raises(ValueError):
            receiver.apply(source(session, amount=amount))
        empty_ledger(receiver)


def test_outbox_acknowledgement_does_not_republish_on_retry(session, tmp_path):
    request = source(session)
    path = tmp_path / "sales.sqlite"
    with service(session, path) as ledger:
        expected = ledger.apply(request)
        (result_id, wire), = ledger.pending()
        assert wire == expected and result_id == tn.GovernedObject.parse(wire).id
        with pytest.raises(KeyError):
            ledger.mark_sent("missing")
        ledger.mark_sent(result_id)
    with service(session, path) as restarted:
        restarted.mark_sent(result_id)
        assert restarted.apply(request) == expected
        assert list(restarted.pending()) == []


def test_delivery_acknowledgements_across_pages(session, tmp_path):
    with service(session, tmp_path / "sales.sqlite") as ledger:
        expected = [ledger.apply(source(session, str(i))) for i in range(130)]
        delivered = []
        for result_id, wire in ledger.pending():
            ledger.mark_sent(result_id)
            delivered.append(wire)
        assert delivered == expected
        assert list(ledger.pending()) == []


@pytest.mark.parametrize("change", ["purpose", "recipient"])
def test_route_change_refuses_pending_receipts(session, tmp_path, monkeypatch, change):
    path = tmp_path / "sales.sqlite"
    with service(session, path) as ledger:
        ledger.apply(source(session))
    if change == "purpose":
        monkeypatch.setattr(example, "SETTLE", tn.UseContext("settlement", "other", "settle"))
    else:
        receipt = example.Receipt
        monkeypatch.setattr(example, "Receipt", lambda k, d, u, check: receipt(k, "other", u, check))
    with pytest.raises(ValueError, match="different route"):
        service(session, path)


@pytest.mark.parametrize("change", [
    "ALTER TABLE effects RENAME COLUMN credited TO total",
    "DROP TABLE outbox",
    "ALTER TABLE inbox ADD COLUMN extra TEXT",
])
def test_schema_drift_fails_at_open(session, tmp_path, change):
    path = tmp_path / "sales.sqlite"
    with service(session, path) as ledger:
        ledger.connection.execute(change)
    with pytest.raises(ValueError, match="schema"):
        service(session, path)


def test_require_all_contributing_contracts(session):
    from tn.policy import PolicyGate

    sale = session.policy("finance.sale")
    other = tn.Governance.from_markdown(session.did, example.POLICY, "other.md", "finance.sale")
    evaluator = OpaEvaluator.from_file(
        example.RULES, sha256=example.RULES_SHA256, entrypoint="tn/settlement/decision",
    )
    gate = PolicyGate(evaluator, example.SETTLE, "sqlite:local-settlement/effects")
    for contracts in [[], [sale, other], [other, sale]]:
        with pytest.raises(tn.UseDenied):
            gate.require(contracts, "lookup", {"sale_id": "sale_id"})
