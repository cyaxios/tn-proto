import hashlib
import json
from pathlib import Path

import polars as pl
import pytest

from tn_polars import CompiledPolicy, Decision, GovernedLazyFrame, PolicyDenied, read_governed_release
from tn_polars.build import build_opa_wasm
from tn_polars.compiler import OpenRouterPolicyCompiler, candidate_to_policy
from tn_polars.opa import OpaWasmEvaluator


TN_BODY = {
    "instruction": "Compute only the requested analytical transformation.",
    "use_for": "Public regional aggregate reporting.",
    "do_not_use_for": "Disclosing individual spend values.",
    "on_violation_or_error": "Record a policy violation.",
    "policy": "tn://policy/customer-spend@1",
}


class RecordingEvaluator:
    def __init__(self, allow):
        self.allow = allow
        self.inputs = []

    def decide(self, policy_input):
        self.inputs.append(policy_input)
        return Decision(allow=self.allow, reason="test decision", decision_id="decision-1")


def policy():
    return CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"region": "public", "spend": "confidential"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 2}},
    })


def test_public_release_carries_tn_body_and_polars_lineage(tmp_path):
    evaluator = RecordingEvaluator(allow=True)
    frame = GovernedLazyFrame(
        pl.DataFrame({"region": ["west", "west", "east"], "spend": [10, 20, 30]}).lazy(),
        policy(), TN_BODY, evaluator,
    )

    artifact = frame.select("region").release(tmp_path / "regions.parquet", to="public")

    manifest = json.loads((tmp_path / "regions.parquet.gov.json").read_text(encoding="utf-8"))
    assert artifact.path.name == "regions.parquet"
    assert manifest["tn_governance"] == TN_BODY
    assert manifest["policy_ref"] == TN_BODY["policy"]
    assert manifest["opa_decision"]["id"] == "decision-1"
    assert manifest["lineage"]["region"] == ["region"]
    assert evaluator.inputs[0]["audience"] == "public"
    received = read_governed_release(tmp_path / "regions.parquet")
    assert received.manifest["tn_governance"] == TN_BODY
    assert received.manifest["lineage"]["region"] == ["region"]


def _region_frame(region):
    return GovernedLazyFrame(
        pl.DataFrame({"region": [region]}).lazy(), policy(), TN_BODY, RecordingEvaluator(True),
    )


def _interrupt_publication(monkeypatch, phase, path):
    manifest = path.with_name(path.name + ".gov.json")
    replace = Path.replace

    def fail_write(staged, *args, **kwargs):
        staged.write_bytes(b"incomplete")
        raise OSError("manifest write interrupted")

    def fail_replace(staged, target):
        if phase == "manifest" and target == manifest:
            raise OSError("manifest replace interrupted")
        if phase == "payload" and target == path:
            metadata = json.loads(manifest.read_text(encoding="utf-8"))
            assert metadata["file_sha256"] == hashlib.sha256(staged.read_bytes()).hexdigest()
            raise OSError("payload replace interrupted")
        return replace(staged, target)

    if phase == "write":
        monkeypatch.setattr(Path, "write_text", fail_write)
    else:
        monkeypatch.setattr(Path, "replace", fail_replace)


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("phase", ["serialize", "write", "manifest", "payload"])
def test_failed_publication_keeps_prior_release_intact(tmp_path, monkeypatch, phase, existing):
    path = tmp_path / "regions.parquet"
    if existing:
        _region_frame("west").release(path, to="public")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    frame = _region_frame("east")
    if phase == "serialize":
        frame.tn_governance["instruction"] = object()
        with pytest.raises(TypeError, match="serializable"):
            frame.release(path, to="public")
    else:
        _interrupt_publication(monkeypatch, phase, path)
        with pytest.raises(OSError, match="interrupted"):
            frame.release(path, to="public")
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    if existing:
        assert read_governed_release(path).payload == before[path.name]


def test_overwrite_publishes_the_new_matching_pair(tmp_path):
    path = tmp_path / "regions.parquet"
    _region_frame("west").release(path, to="public")
    _region_frame("east").release(path, to="public")
    received = read_governed_release(path)
    assert pl.read_parquet(received.payload).to_dicts() == [{"region": "east"}]
    assert {p.name for p in tmp_path.iterdir()} == {path.name, path.name + ".gov.json"}


def test_denied_release_does_not_write_parquet(tmp_path):
    frame = GovernedLazyFrame(
        pl.DataFrame({"spend": [10, 20]}).lazy(), policy(), TN_BODY,
        RecordingEvaluator(allow=False),
    ).with_columns((pl.col("spend") * 2).alias("double_spend"))

    with pytest.raises(PolicyDenied, match="test decision"):
        frame.select("double_spend").release(tmp_path / "blocked.parquet", to="public")

    assert not (tmp_path / "blocked.parquet").exists()


def test_grouped_county_derived_from_zip_keeps_zip_lineage(tmp_path):
    evaluator = RecordingEvaluator(allow=True)
    frame = GovernedLazyFrame(
        pl.DataFrame({"bidder_zip": ["34236", "34236"]}).lazy(),
        CompiledPolicy.from_dict({
            "schema": "tn.polars-policy.v1", "policy_ref": TN_BODY["policy"],
            "fields": {"bidder_zip": "confidential"}, "release": {},
        }),
        TN_BODY, evaluator,
    )

    frame.with_columns(
        pl.col("bidder_zip").replace_strict({"34236": "Sarasota County"}).alias("county")
    ).group_by("county").agg(
        pl.len().alias("bid_count")
    ).release(tmp_path / "county_counts.parquet", to="public")

    county = next(column for column in evaluator.inputs[0]["columns"] if column["name"] == "county")
    assert county["sources"] == ["bidder_zip"]
    assert county["classification"] == "confidential"


def test_embedded_opa_wasm_decides_public_release(tmp_path):
    policy_wasm, policy_data = build_opa_wasm(policy(), tmp_path)
    evaluator = OpaWasmEvaluator(policy_wasm, policy_data)

    allowed = evaluator.decide({
        "policy_ref": TN_BODY["policy"], "operation": "release", "audience": "public",
        "columns": [{"name": "region", "classification": "public", "sources": ["region"]}],
        "row_selection_sources": [],
        "aggregate_support": {"known": True, "aggregated": False, "group_sizes": []},
    })
    denied = evaluator.decide({
        "policy_ref": TN_BODY["policy"], "operation": "release", "audience": "public",
        "columns": [{"name": "double_spend", "classification": "confidential", "sources": ["spend"]}],
        "row_selection_sources": [],
    })

    assert allowed.allow is True
    assert denied.allow is False
    assert "non-public" in denied.reason


def test_embedded_opa_wasm_keeps_confidential_bid_data_internal(tmp_path):
    policy_wasm, policy_data = build_opa_wasm(policy(), tmp_path)
    evaluator = OpaWasmEvaluator(policy_wasm, policy_data)

    internal = evaluator.decide({
        "policy_ref": TN_BODY["policy"], "operation": "release", "audience": "internal",
        "columns": [{"name": "bidder_zip", "classification": "confidential", "sources": ["bidder_zip"]}],
        "row_selection_sources": [],
    })

    assert internal.allow is True


def test_llm_candidate_is_bound_to_tn_policy_and_declared_schema():
    candidate = {
        "schema": "tn.polars-policy-candidate.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"region": "public", "spend": "confidential"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 2}},
    }

    compiled = candidate_to_policy(candidate, TN_BODY, {"region", "spend"})

    assert compiled.policy_ref == TN_BODY["policy"]
    assert compiled.level("spend") == "confidential"


def test_compiled_policy_serializes_to_its_runtime_document():
    compiled = policy()

    assert compiled.to_dict() == {
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"region": "public", "spend": "confidential"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 2}},
    }


def test_openrouter_schema_closes_the_declared_field_object():
    schema = OpenRouterPolicyCompiler.candidate_schema({"region", "spend"})
    fields = schema["schema"]["properties"]["fields"]

    assert fields["additionalProperties"] is False
    assert set(fields["properties"]) == {"region", "spend"}
    assert set(fields["required"]) == {"region", "spend"}


def test_openrouter_request_carries_review_context_without_changing_schema():
    compiler = OpenRouterPolicyCompiler(api_key="test-key")

    request = compiler.build_request(
        TN_BODY,
        {"region", "spend"},
        supporting_context={
            "polars_code": "frame.group_by('region').agg(pl.len())",
            "expected_output": {"columns": ["region", "bid_count"]},
        },
    )

    prompt = json.loads(request["messages"][0]["content"])
    assert prompt["supporting_context"]["polars_code"] == "frame.group_by('region').agg(pl.len())"
    assert prompt["supporting_context"]["expected_output"]["columns"] == ["region", "bid_count"]
    assert request["response_format"]["json_schema"] == compiler.candidate_schema({"region", "spend"})
