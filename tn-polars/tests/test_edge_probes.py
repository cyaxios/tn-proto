"""Edge probes: lineage survival, tamper-by-append, and tampered signed cards."""

import json

import polars as pl
import pytest

from tn_polars import CompiledPolicy, Decision, PolicyDenied
from tn_polars.admission import admit
from tn_polars.delta import read_governed_delta
from tn_polars.c2pa_card import make_release_card, read_release_card

TN_BODY = {
    "instruction": "Compute only the requested analytical transformation.",
    "use_for": "Internal risk reporting.",
    "do_not_use_for": "External disclosure.",
    "on_violation_or_error": "Record a policy violation.",
    "policy": "tn://policy/desk-risk@1",
}


class AllowingEvaluator:
    def decide(self, policy_input):
        return Decision(allow=True, reason="allowed for test", decision_id="d-1")


def policy():
    return CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"account_id": "public", "notional": "public",
                   "var_95": "confidential", "credit_spread": "confidential"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 5}},
    })


def governed():
    frame = pl.LazyFrame({
        "account_id": ["a1", "a2"], "notional": [1_000_000.0, 2_000_000.0],
        "var_95": [12.5, 9.0], "credit_spread": [140.0, 90.0],
    })
    return admit(frame, policy(), TN_BODY, AllowingEvaluator())


def test_rename_does_not_launder_covered_lineage(tmp_path):
    frame = governed().with_columns(
        (pl.col("var_95") * 2).alias("doubled")
    ).rename({"doubled": "innocent_name"}).select("account_id", "innocent_name")
    artifact = frame.release(tmp_path / "renamed.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["covered_columns"] == ["innocent_name"]
    assert manifest["lineage"]["innocent_name"] == ["var_95"]


def test_group_by_covered_key_keeps_key_covered(tmp_path):
    frame = governed().group_by("var_95").agg(pl.col("notional").sum())
    artifact = frame.release(tmp_path / "grouped.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert "var_95" in manifest["covered_columns"]
    assert "notional" not in manifest["covered_columns"]


def test_filter_by_covered_column_is_recorded_as_row_selection(tmp_path):
    frame = governed().filter(pl.col("var_95") > 10.0).select("account_id")
    artifact = frame.release(tmp_path / "filtered.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["covered_columns"] == []
    assert manifest["row_selection_sources"] == ["var_95"]


def test_chained_derivation_stays_covered_through_intermediate_drop(tmp_path):
    frame = governed().with_columns(
        (pl.col("var_95") * pl.col("credit_spread") / 100).alias("var_factor")
    ).with_columns(
        (pl.col("var_factor") * pl.col("notional") / 1e6).alias("exposure")
    ).select("account_id", "exposure")
    artifact = frame.release(tmp_path / "chained.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["covered_columns"] == ["exposure"]
    assert set(manifest["lineage"]["exposure"]) >= {"var_95", "credit_spread"}


def test_plain_append_to_governed_delta_table_is_refused(tmp_path):
    frame = governed().select("account_id", "notional")
    frame.release_delta(tmp_path / "table", to="internal")
    pl.DataFrame({"account_id": ["x"], "notional": [1.0]}).write_delta(
        tmp_path / "table", mode="append")
    with pytest.raises(PolicyDenied, match="plain writer"):
        read_governed_delta(tmp_path / "table", current_policy=policy())


def test_tampered_signed_card_fails_validation(tmp_path):
    frame = governed().select("account_id", "notional")
    artifact = frame.release(tmp_path / "r.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    card = make_release_card(manifest, tmp_path / "card.png")
    body = bytearray(card.read_bytes())
    body[len(body) // 2] ^= 0xFF
    (tmp_path / "tampered.png").write_bytes(bytes(body))
    with pytest.raises(Exception):
        read_release_card(tmp_path / "tampered.png")


def test_admission_refusal_explains_owner_and_next_step():
    frame = pl.LazyFrame({"account_id": ["a1"], "notional": [1.0],
                          "var_95": [1.0], "credit_spread": [1.0],
                          "surprise_field": [9.9]})
    with pytest.raises(PolicyDenied) as failure:
        admit(frame, policy(), TN_BODY, AllowingEvaluator())
    message = str(failure.value)
    assert "surprise_field" in message
    assert "data governance" in message
    assert "regenerates" in message


def test_builder_prepare_load_returns_new_bound_objects():
    from tn_polars.builder import GovernedPolars
    prepared = GovernedPolars.prepare(policy(), TN_BODY, AllowingEvaluator())
    frame = pl.LazyFrame({"account_id": ["a1"], "notional": [1.0],
                          "var_95": [1.0], "credit_spread": [1.0]})
    first = prepared.load(frame)
    second = prepared.load(frame)
    assert first is not second
    assert first.sources == second.sources


def test_builder_dtype_pin_halts_on_type_change():
    from tn_polars.builder import GovernedPolars
    prepared = GovernedPolars.prepare(
        policy(), TN_BODY, AllowingEvaluator(),
        dtypes={"var_95": "Float64"})
    bad = pl.LazyFrame({"account_id": ["a1"], "notional": [1.0],
                        "var_95": ["12.5"], "credit_spread": [1.0]})
    with pytest.raises(PolicyDenied, match="Platform ops updates the profile"):
        prepared.load(bad)


def test_builder_dtype_pin_accepts_declared_types():
    from tn_polars.builder import GovernedPolars
    prepared = GovernedPolars.prepare(
        policy(), TN_BODY, AllowingEvaluator(),
        dtypes={"var_95": "Float64", "credit_spread": "Float64"})
    frame = pl.LazyFrame({"account_id": ["a1"], "notional": [1.0],
                          "var_95": [1.0], "credit_spread": [1.0]})
    assert prepared.load(frame).covered_columns() == ["credit_spread", "var_95"]


def test_unknown_source_classifies_confidential_not_public():
    assert policy().level("column_nobody_declared") == "confidential"


def test_opa_denies_unknown_row_selection_source(tmp_path):
    from tn_polars.build import build_opa_wasm
    from tn_polars.opa import OpaWasmEvaluator
    wasm, data = build_opa_wasm(policy(), tmp_path)
    evaluator = OpaWasmEvaluator(wasm, data)
    decision = evaluator.decide({
        "policy_ref": TN_BODY["policy"], "operation": "release",
        "audience": "internal", "columns": [],
        "row_selection_sources": ["typo_column"],
    })
    assert not decision.allow
    assert "not classified" in decision.reason
