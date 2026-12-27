"""Use compiled, application-specific Rego without coupling the runtime to a particular dataset."""

import json
import subprocess
import tarfile

import polars as pl
import pytest

from tn_polars import (
    CompiledPolicy, GovernedLazyFrame, OpaWasmEvaluator, PolicyDenied, governed_handoff,
)
from tn_polars.build import _opa_binary
from tn_polars.handoff import WARN_DIRECTIVE


@pytest.fixture(scope="module")
def wasm(tmp_path_factory):
    directory = tmp_path_factory.mktemp("policy")
    source = directory / "policy.rego"
    source.write_text("""
package workflow

default decision := {"allow": false, "reason": "incorrect use or lineage",
                     "actions": [{"action": "record_refusal"}]}
decision := data.success if {
    input.policy_ref == "inventory"
    input.audience == "operations"
    input.operation == "release"
    input.use.purpose == "restocking"
    input.columns == [{"name": "items", "classification": "public", "sources": ["units"]}]
    "reserved" in input.row_selection_sources
    "code" in input.row_selection_sources
    input.aggregate_support.known
    input.aggregate_support.aggregated
    input.aggregate_support.output_rows == 1
    # Two distinct rows from each of the two joined sources.
    input.aggregate_support.group_sizes == [4]
}
""", encoding="utf-8")
    archive = directory / "test.tar.gz"
    subprocess.run([_opa_binary(), "build", "-t", "wasm", "-e", "workflow/decision",
                    "-o", str(archive), str(source)], check=True)
    with tarfile.open(archive) as bundle:
        return bundle.extractfile(next(m for m in bundle if m.name.endswith("/policy.wasm"))).read()


def inventory(wasm, decision):
    evaluator = OpaWasmEvaluator.from_bytes(wasm, json.dumps({"success": decision}).encode())
    policy = CompiledPolicy("tn.polars-policy.v1", "inventory",
                            {"code": "internal", "reserved": "confidential", "units": "public"}, {})

    def make(data):
        return GovernedLazyFrame(pl.LazyFrame(data), policy, {"policy": policy.policy_ref}, evaluator)

    stock = make({"code": [1, 2, 3], "units": [4, 6, 9]})
    choices = make({"code": [1, 2, 3], "reserved": [False, False, True]}).filter(~pl.col("reserved"))
    return stock.join(choices, on="code").select(pl.col("units").sum().alias("items"))


def test_ordered_actions_use_real_join_filter_and_aggregate_facts(wasm):
    actions = [{"action": "record", "destination": "audit", "notes": ["filtered"]},
               {"action": "attribute", "field": "reserved"}]
    frame = inventory(wasm, {"allow": True, "reason": "approved", "actions": actions})
    decision, rows = frame.evaluate_release(to="operations", use={"purpose": "restocking"})
    assert decision.allow and decision.reason == "approved"
    assert decision.actions == tuple(actions)
    assert rows.to_dicts() == [{"items": 10}]
    refused, hidden = frame.evaluate_release(to="operations", use={"purpose": "sales", "audience": "operations"})
    assert refused.allow is False and hidden is None
    assert refused.actions == ({"action": "record_refusal"},)
    assert refused.decision_id != decision.decision_id
    # Nested context cannot replace the endpoint's top-level recipient.
    refused, hidden = frame.evaluate_release(to="external", use={"purpose": "restocking", "audience": "operations"})
    assert not refused.allow and hidden is None


def test_an_older_module_returns_no_actions(wasm):
    decision, rows = inventory(wasm, {"allow": True, "reason": "accepted"}).evaluate_release(
        to="operations", use={"purpose": "restocking"})
    assert decision.allow and decision.actions == () and rows.item() == 10


@pytest.mark.parametrize("response", [
    {"allow": "yes", "reason": "ok"}, {"allow": True, "reason": 1},
    {"allow": True, "reason": "ok", "obligations": ["audit"]},
    *({"allow": True, "reason": "ok", "actions": bad}
      for bad in (None, "audit", {}, [1], [{}], [{"action": "  "}], [{"action": "log"}, {"action": 7}]))
])
def test_unrecognized_decisions_never_silently_lose_obligations(wasm, response):
    with pytest.raises(PolicyDenied):
        inventory(wasm, response).evaluate_release(to="operations", use={"purpose": "restocking"})


def test_native_frame_and_wrong_reference_cannot_use_plain_evaluator(wasm):
    frame = inventory(wasm, {"allow": True, "reason": "accepted"})
    frame.tn_governance["policy"] = "other"
    with pytest.raises(PolicyDenied, match="reference"):
        frame.evaluate_release(to="operations", use={"purpose": "restocking"})
    frame._tn = object()
    with pytest.raises(PolicyDenied, match="release_tn"):
        frame.evaluate_release(to="operations", use={"purpose": "restocking"})


def test_no_implicit_file_release_with_unhandled_actions(wasm, tmp_path):
    frame = inventory(wasm, {"allow": True, "reason": "approved"})
    # Legacy APIs do not pass a purpose. The refusal carries a required action.
    path = tmp_path / "report.parquet"
    with pytest.raises(PolicyDenied, match="actions"):
        governed_handoff(frame, path, audience="operations", directive=WARN_DIRECTIVE)
    assert not path.exists()


def test_ordinary_writers_cannot_drop_required_actions(wasm, tmp_path):
    frame = inventory(wasm, {"allow": True, "reason": "approved", "actions": [{"action": "audit"}]})
    decide = frame.evaluator.decide
    frame.evaluator.decide = lambda facts: decide({**facts, "use": {"purpose": "restocking"}})
    path = tmp_path / "checks.parquet"
    with pytest.raises(PolicyDenied, match="actions"):
        frame.release(path, to="operations")
    with pytest.raises(PolicyDenied, match="actions"):
        governed_handoff(frame, path, audience="operations")
    assert not list(tmp_path.iterdir())
