import json

import polars as pl
import pytest

from tn_polars import CompiledPolicy, Decision, GovernedLazyFrame, PolicyDenied
from tn_polars.admission import SchemaPinViolation, admit
from tn_polars.delta import read_governed_delta
from tn_polars.labels import msip_label_metadata, sensitivity_block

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


def matching_frame():
    return pl.LazyFrame({
        "account_id": ["a1"], "notional": [1_000_000.0],
        "var_95": [12.5], "credit_spread": [140.0],
    })


def governed():
    return admit(matching_frame(), policy(), TN_BODY, AllowingEvaluator())


def test_admit_returns_governed_frame_for_exact_schema():
    assert isinstance(governed(), GovernedLazyFrame)


def test_unmapped_vendor_column_halts_admission():
    frame = matching_frame().with_columns(pl.lit(1.0).alias("new_vendor_field"))
    with pytest.raises(SchemaPinViolation, match="new_vendor_field"):
        admit(frame, policy(), TN_BODY, AllowingEvaluator())


def test_missing_declared_column_halts_admission():
    with pytest.raises(SchemaPinViolation, match="credit_spread"):
        admit(matching_frame().drop("credit_spread"), policy(), TN_BODY, AllowingEvaluator())


def test_schema_pin_violation_fails_closed_as_policy_denied():
    assert issubclass(SchemaPinViolation, PolicyDenied)


def test_release_manifest_records_covered_columns_and_label(tmp_path):
    frame = governed().with_columns(
        (pl.col("var_95") * pl.col("credit_spread") / 100).alias("var_factor")
    ).select("account_id", "var_factor")
    artifact = frame.release(tmp_path / "risk.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["covered_columns"] == ["var_factor"]
    assert manifest["sensitivity_label"]["name"] == "Confidential - Third-Party Licensed"


def test_release_of_desk_columns_only_gets_general_label(tmp_path):
    frame = governed().select("account_id", "notional")
    artifact = frame.release(tmp_path / "desk.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["covered_columns"] == []
    assert manifest["sensitivity_label"] == {"name": "General"}


def test_msip_metadata_emitted_only_with_tenant_guid():
    plain = sensitivity_block(["var_factor"])
    assert "msip_metadata" not in plain
    tenant = sensitivity_block(["var_factor"], {
        "covered": {"name": "Confidential", "guid": "1234-abcd"},
        "clear": {"name": "General"},
    })
    assert tenant["msip_metadata"]["MSIP_Label_1234-abcd_Enabled"] == "true"
    assert tenant["msip_metadata"]["MSIP_Label_1234-abcd_Name"] == "Confidential"


def test_msip_metadata_carries_site_id_when_supplied():
    metadata = msip_label_metadata("Confidential", guid="g-1", site_id="s-9")
    assert metadata["MSIP_Label_g-1_SiteId"] == "s-9"


def test_delta_release_carries_basis_in_commit_and_next_hop_reads_it(tmp_path):
    frame = governed().with_columns(
        (pl.col("var_95") * pl.col("credit_spread") / 100).alias("var_factor")
    ).select("account_id", "var_factor")
    version = frame.release_delta(tmp_path / "risk_delta", to="internal")
    assert version == 0

    release = read_governed_delta(tmp_path / "risk_delta", current_policy=policy())
    assert release.manifest["policy_ref"] == TN_BODY["policy"]
    assert release.manifest["covered_columns"] == ["var_factor"]


def test_delta_release_fails_closed_under_policy_skew(tmp_path):
    governed().select("account_id").release_delta(tmp_path / "skew_delta", to="internal")
    changed = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"account_id": "internal", "notional": "public",
                   "var_95": "confidential", "credit_spread": "confidential"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 5}},
    })
    with pytest.raises(PolicyDenied, match="deprecated policy"):
        read_governed_delta(tmp_path / "skew_delta", current_policy=changed)


def test_plain_delta_table_is_refused(tmp_path):
    pl.DataFrame({"a": [1]}).write_delta(tmp_path / "plain_delta")
    with pytest.raises(PolicyDenied, match="no tn-polars governance commit"):
        read_governed_delta(tmp_path / "plain_delta")


def test_empty_delta_history_is_refused(tmp_path, monkeypatch):
    class EmptyTable:
        def history(self, limit):
            assert limit == 1
            return iter(())

    monkeypatch.setattr("tn_polars.delta.DeltaTable", lambda path: EmptyTable())
    with pytest.raises(PolicyDenied, match="no tn-polars governance commit"):
        read_governed_delta(tmp_path / "empty_delta")
