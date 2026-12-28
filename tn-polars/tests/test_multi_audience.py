import hashlib
import json

import pytest

from tn.policy import Decision, PolicyDenied
from tn_polars import CompiledPolicy
from tn_polars.build import build_opa_wasm
from tn_polars.opa import OpaWasmEvaluator

POLICY_REF = "tn://policy/msci-bbg-derived@1"

DESK_AUDIENCES = {"internal_analytics": "internal", "external_client": "public"}


def desk_policy():
    return CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": POLICY_REF,
        "fields": {"ticker": "public", "sector": "public",
                   "last_price": "internal", "msci_esg_score": "internal"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 2}},
    })


def evaluator(tmp_path):
    wasm, data = build_opa_wasm(desk_policy(), tmp_path, audiences=DESK_AUDIENCES)
    return OpaWasmEvaluator(wasm, data)


def release_input(audience, columns, row_sources=()):
    return {
        "policy_ref": POLICY_REF, "operation": "release", "audience": audience,
        "columns": columns, "row_selection_sources": list(row_sources),
    }


def test_internal_clearance_sees_vendor_columns(tmp_path):
    decision = evaluator(tmp_path).decide(release_input("internal_analytics", [
        {"name": "last_price", "classification": "internal", "sources": ["last_price"]},
        {"name": "msci_esg_score", "classification": "internal", "sources": ["msci_esg_score"]},
    ]))

    assert decision.allow is True


def test_external_clearance_denies_vendor_derived_columns(tmp_path):
    decision = evaluator(tmp_path).decide(release_input("external_client", [
        {"name": "return_pct", "classification": "internal", "sources": ["last_price"]},
    ]))

    assert decision.allow is False
    assert "non-public output" in decision.reason


def test_external_clearance_denies_restricted_row_selection(tmp_path):
    decision = evaluator(tmp_path).decide(release_input(
        "external_client",
        [{"name": "ticker", "classification": "public", "sources": ["ticker"]}],
        row_sources=["msci_esg_score"],
    ))

    assert decision.allow is False
    assert "row-selection" in decision.reason


def test_unknown_audience_is_denied(tmp_path):
    decision = evaluator(tmp_path).decide(release_input("shadow_desk", [
        {"name": "ticker", "classification": "public", "sources": ["ticker"]},
    ]))

    assert decision.allow is False
    assert "audience" in decision.reason


def test_default_audiences_preserve_public_and_internal(tmp_path):
    wasm, data = build_opa_wasm(desk_policy(), tmp_path)
    decision = OpaWasmEvaluator(wasm, data).decide(release_input("internal", [
        {"name": "last_price", "classification": "internal", "sources": ["last_price"]},
    ]))

    assert decision.allow is True


def test_shared_module_keeps_audience_data_separate(tmp_path):
    wasm, data_path = build_opa_wasm(desk_policy(), tmp_path, audiences=DESK_AUDIENCES)
    desk = OpaWasmEvaluator(wasm, data_path)
    data = json.loads(data_path.read_bytes())
    data["tn_polars"]["policy"]["audiences"]["internal_analytics"] = "public"
    restricted = OpaWasmEvaluator.from_bytes(wasm.read_bytes(), json.dumps(data).encode())
    request = release_input("internal_analytics", [
        {"name": "last_price", "classification": "internal", "sources": ["last_price"]},
    ])

    first = desk.decide(request)
    assert isinstance(first, Decision)
    assert first.allow and not restricted.decide(request).allow
    assert desk.decide(request) == first
    assert first.decision_id == hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()[:16]


def test_invalid_compiled_audience_stops_loading(tmp_path):
    wasm, data_path = build_opa_wasm(desk_policy(), tmp_path)
    data = json.loads(data_path.read_bytes())
    data["tn_polars"]["policy"]["audiences"]["external"] = "unknown"
    with pytest.raises(PolicyDenied, match="audience"):
        OpaWasmEvaluator.from_bytes(wasm.read_bytes(), json.dumps(data).encode())
