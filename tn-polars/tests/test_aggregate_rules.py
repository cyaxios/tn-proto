import polars as pl
import pytest

from tn_polars import CompiledPolicy, GovernedLazyFrame, PolicyDenied
from tn_polars.build import build_opa_wasm
from tn_polars.opa import OpaWasmEvaluator


def governed(tmp_path, rows, *, allow=True, minimum=2, confidential=False):
    policy = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1", "policy_ref": "tn://aggregates",
        "fields": {name: "confidential" if confidential and name == "x" else "public"
                   for name in rows},
        "release": {"public": {"allow_aggregates": allow, "min_group_size": minimum}},
    })
    wasm, data = build_opa_wasm(policy, tmp_path)
    return GovernedLazyFrame(pl.DataFrame(rows).lazy(), policy,
                             {"policy": policy.policy_ref}, OpaWasmEvaluator(wasm, data))


def test_real_opa_allows_supported_aggregate(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]})
    result = frame.group_by("g").agg(pl.col("x").sum()).release(tmp_path / "out.parquet", to="public")
    assert pl.read_parquet(result.path).to_dicts() == [{"g": "a", "x": 3}]


@pytest.mark.parametrize("allow,minimum", [(False, 1), (True, 3)])
def test_real_opa_refuses_disallowed_or_undersized_aggregate(tmp_path, allow, minimum):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]}, allow=allow, minimum=minimum)
    with pytest.raises(PolicyDenied, match="aggregate|group"):
        frame.group_by("g").agg(pl.col("x").sum()).release(tmp_path / "out.parquet", to="public")
    assert not (tmp_path / "out.parquet").exists()


def test_join_multiplicity_does_not_inflate_source_support(tmp_path):
    left = governed(tmp_path / "left", {"g": ["a"], "x": [1]}, minimum=5)
    right = governed(tmp_path / "right", {"g": ["a", "a", "a"], "y": [1, 2, 3]}, minimum=5)
    with pytest.raises(PolicyDenied, match="group"):
        left.join(right, on="g").group_by("g").agg(pl.col("x").sum()).release(tmp_path / "out.parquet", to="public")


def test_filter_after_aggregation_checks_only_released_groups(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a", "b"], "x": [1, 2, 9]})
    grouped = frame.group_by("g").agg(pl.col("x").sum()).with_columns((pl.col("x") * 2).alias("total"))
    with pytest.raises(PolicyDenied, match="group"):
        grouped.select("g", "total").release(tmp_path / "denied.parquet", to="public")
    allowed = grouped.filter(pl.col("g") == "a").select("g", "total")
    result = allowed.release(tmp_path / "allowed.parquet", to="public")
    assert pl.read_parquet(result.path).to_dicts() == [{"g": "a", "total": 6}]


@pytest.mark.parametrize("release", [
    {"public": {"allow_aggregates": True, "min_group_size": 0}},
    {"public": {"allow_aggregates": True, "min_group_size": True}},
    {"public": {"allow_aggregates": True, "min_group_size": 2, "unknown": True}},
    {"unknown": {}},
])
def test_compiled_policy_rejects_unsupported_requirements(release):
    with pytest.raises(ValueError):
        CompiledPolicy.from_dict({"schema": "tn.polars-policy.v1", "policy_ref": "p",
                                  "fields": {"x": "public"}, "release": release})


@pytest.mark.parametrize("expression", [
    pl.col("x").sum(), pl.col("x").mean(), pl.col("x").min(), pl.col("x").max(),
    pl.col("x").count(), pl.len(), pl.col("x").first(), pl.col("x").last(),
    pl.col("x").n_unique(), pl.col("x").median(), pl.col("x").std(), pl.col("x").var(),
    pl.col("x").quantile(0.5),
])
def test_normal_grouped_and_global_reductions_remain_supported(tmp_path, expression):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]})
    for index, result in enumerate([frame.group_by("g").agg(expression), frame.select(expression)]):
        result.release(tmp_path / f"out{index}.parquet", to="public")


@pytest.mark.parametrize("expression", [
    pl.col("x").filter(pl.col("x") > 1).sum(), pl.col("x").head(1).sum(),
    pl.col("x").implode(), pl.col("x").shift(1).sum(),
])
def test_unknown_aggregate_support_refuses_required_rules(tmp_path, expression):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]})
    with pytest.raises(PolicyDenied, match="support"):
        frame.group_by("g").agg(expression).release(tmp_path / "out.parquet", to="public")


def test_aggregate_permission_does_not_declassify_confidential_input(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]}, confidential=True)
    with pytest.raises(PolicyDenied, match="non-public"):
        frame.group_by("g").agg(pl.col("x").sum()).release(tmp_path / "out.parquet", to="public")


def test_raw_projection_is_not_subject_to_aggregate_minimum(tmp_path):
    frame = governed(tmp_path, {"g": ["a"], "x": [1]}, allow=False, minimum=100)
    frame.select("x").release(tmp_path / "out.parquet", to="public")


def test_nested_aggregation_does_not_erase_small_original_groups(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a", "b"], "x": [1, 2, 3]})
    with pytest.raises(PolicyDenied, match="group"):
        frame.group_by("g").agg(pl.col("x").sum()).select(pl.col("x").sum()).release(
            tmp_path / "out.parquet", to="public")


def test_release_writes_the_materialization_whose_support_opa_checked(tmp_path):
    path = tmp_path / "input.csv"
    path.write_text("g,x\na,1\na,2\n")
    original = governed(tmp_path / "opa", {"g": ["a", "a"], "x": [1, 2]})
    frame = GovernedLazyFrame(pl.scan_csv(path), original.policy, original.tn_governance,
                             original.evaluator).group_by("g").agg(pl.col("x").sum())
    real_decide = original.evaluator.decide
    def change_input_after_check(request):
        decision = real_decide(request)
        path.write_text("g,x\nb,999\n")
        return decision
    original.evaluator.decide = change_input_after_check
    output = frame.release(tmp_path / "out.parquet", to="public")
    assert pl.read_parquet(output.path).to_dicts() == [{"g": "a", "x": 3}]


def test_callers_cannot_supply_private_support_columns(tmp_path):
    frame = governed(tmp_path, {"g": ["a"], "x": [1]})
    hidden = frame._support.hidden[0]
    with pytest.raises(PolicyDenied, match="reserved"):
        frame.with_columns(pl.lit([1000]).alias(hidden))


def test_literal_projection_preserves_polars_cardinality(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]})
    output = frame.select(pl.lit(7).alias("constant")).release(tmp_path / "out.parquet", to="public")
    assert pl.read_parquet(output.path).to_dicts() == [{"constant": 7}]


def test_raw_semi_join_remains_allowed_but_unknown_aggregate_support_refuses(tmp_path):
    left = governed(tmp_path / "left", {"g": ["a", "a"], "x": [1, 2]})
    right = governed(tmp_path / "right", {"g": ["a"], "y": [3]})
    joined = left.join(right, on="g", how="semi")
    joined.select("x").release(tmp_path / "raw.parquet", to="public")
    with pytest.raises(PolicyDenied, match="support"):
        joined.select(pl.col("x").sum()).release(tmp_path / "aggregate.parquet", to="public")


def test_same_source_self_join_cannot_duplicate_contributors(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a"], "x": [1, 2]}, minimum=3)
    with pytest.raises(PolicyDenied, match="group"):
        frame.join(frame, on="g").group_by("g").agg(pl.col("x").sum()).release(
            tmp_path / "out.parquet", to="public")


@pytest.mark.parametrize("audiences", [{"public": "publci"}, {"public": None}, {"": "public"}])
def test_invalid_audience_clearance_is_rejected_before_build(tmp_path, audiences):
    policy = CompiledPolicy.from_dict({"schema": "tn.polars-policy.v1", "policy_ref": "p", "fields": {}, "release": {}})
    with pytest.raises(ValueError, match="clearance"):
        build_opa_wasm(policy, tmp_path / "build", audiences=audiences)
    assert not (tmp_path / "build").exists()


def test_empty_audience_map_explicitly_refuses_every_destination(tmp_path):
    policy = CompiledPolicy.from_dict({"schema": "tn.polars-policy.v1", "policy_ref": "p", "fields": {}, "release": {}})
    evaluator = OpaWasmEvaluator(*build_opa_wasm(policy, tmp_path, audiences={}))
    assert not evaluator.decide({"policy_ref": "p", "operation": "release", "audience": "public",
                                 "columns": [], "row_selection_sources": []}).allow


def test_series_literals_cannot_fabricate_full_source_support(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a", "a"], "x": [1, 2, 3]}, minimum=3)
    projected = frame.select(
        pl.lit(pl.Series(["a", "b", "c"])).alias("g"),
        pl.lit(pl.Series([10, 20, 30])).alias("x"))
    with pytest.raises(PolicyDenied, match="support"):
        projected.group_by("g").agg(pl.col("x").sum()).release(tmp_path / "out.parquet", to="public")
    assert not (tmp_path / "out.parquet").exists()


@pytest.mark.parametrize("expression", [
    pl.col("x") + pl.col("x").sum(),
    pl.when(pl.col("x") > 1).then(pl.col("x").sum()).otherwise(0),
    pl.col("x").clip(upper_bound=pl.col("x").sum()),
])
def test_mixed_row_and_reducer_is_not_a_scalar_aggregate(tmp_path, expression):
    frame = governed(tmp_path, {"g": ["a", "a", "a"], "x": [1, 2, 3]}, minimum=3)
    with pytest.raises(PolicyDenied, match="support"):
        frame.group_by("g").agg(expression.alias("result")).release(tmp_path / "out.parquet", to="public")
    assert not (tmp_path / "out.parquet").exists()


@pytest.mark.parametrize("expression,expected", [
    (pl.col("x").sum() + 1, 7),
    (pl.col("x").sum() + pl.col("x").mean(), 8.0),
    ((pl.col("x") + 1).sum(), 9),
    ((pl.col("x") + pl.col("x").sum()).sum(), 24),
    (pl.when(pl.col("x").sum() > 1).then(pl.col("x").mean()).otherwise(0), 2.0),
    (pl.col("x").sum().clip(upper_bound=5), 5),
    (pl.col("x").sum().cast(pl.Float64) + pl.lit(1, dtype=pl.Int32), 7.0),
    (pl.when(pl.col("x") > 1).then(pl.col("x").sum()).otherwise(0).sum(), 12),
    (pl.col("x").clip(upper_bound=pl.col("x").sum()).sum(), 6),
    (pl.lit(7), 7),
])
def test_proven_scalar_aggregate_arithmetic_remains_allowed(tmp_path, expression, expected):
    frame = governed(tmp_path, {"g": ["a", "a", "a"], "x": [1, 2, 3]}, minimum=3)
    output = frame.group_by("g").agg(expression.alias("result")).release(tmp_path / "out.parquet", to="public")
    assert pl.read_parquet(output.path).to_dicts() == [{"g": "a", "result": expected}]


@pytest.mark.parametrize("expression", [
    pl.lit(pl.Series([10, 20, 30])).cast(pl.Int64).sum(),
    (pl.lit(pl.Series([10, 20, 30])) + 1).sum(),
    pl.lit([10, 20, 30]),
])
def test_unsupported_literal_shapes_cannot_be_laundered_by_outer_reducer(tmp_path, expression):
    frame = governed(tmp_path, {"g": ["a", "a", "a"], "x": [1, 2, 3]}, minimum=3)
    with pytest.raises(PolicyDenied, match="support"):
        frame.group_by("g").agg(expression.alias("result")).release(tmp_path / "out.parquet", to="public")


def test_scalar_literal_projection_keeps_previous_small_group_obligations(tmp_path):
    frame = governed(tmp_path, {"g": ["a", "a", "b"], "x": [1, 2, 3]}, minimum=2)
    with pytest.raises(PolicyDenied, match="group"):
        frame.group_by("g").agg(pl.col("x").sum()).select(pl.lit(7).alias("constant")).release(
            tmp_path / "out.parquet", to="public")


def test_stock_rules_use_pinned_wasm_with_fresh_policy_data(tmp_path, monkeypatch):
    import tarfile
    import tn_polars.build as build

    monkeypatch.setattr(build, "compile_opa", lambda *a, **kw: pytest.fail("unexpected compiler"))
    rows = {"x": [1, 2]}
    governed(tmp_path, rows, minimum=2).select(pl.col("x").sum()).release(
        tmp_path / "ok.parquet", to="public")
    first = (tmp_path / "data.json").read_bytes()
    frame = governed(tmp_path, rows, minimum=3)
    with pytest.raises(PolicyDenied):
        frame.select(pl.col("x").sum()).release(tmp_path / "refused.parquet", to="public")
    with tarfile.open(tmp_path / "bundle.tar.gz") as bundle:
        assert bundle.extractfile("/policy.wasm").read() == (tmp_path / "policy.wasm").read_bytes()
        assert bundle.extractfile("/data.json").read() == (tmp_path / "data.json").read_bytes() != first


def test_bundled_evaluator_pin_is_checked(tmp_path, monkeypatch):
    monkeypatch.setattr("tn_polars.build._WASM_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="evaluator"):
        governed(tmp_path, {"x": [1, 2]})
