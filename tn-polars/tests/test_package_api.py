def test_public_installed_workflow_api():
    from tn_polars import (
        GovernedPolars, OpaWasmEvaluator, build_opa_wasm,
        EvaluatorArtifactPaths, RegistryEntry, verified_edition_entry,
    )

    assert callable(GovernedPolars.load_from_tn)
    assert callable(OpaWasmEvaluator.from_bytes)
    assert callable(build_opa_wasm)
    assert callable(EvaluatorArtifactPaths)
    assert callable(RegistryEntry)
    assert callable(verified_edition_entry)


def test_quantile_parameter_with_multiple_values_cannot_prove_scalar_support():
    import polars as pl
    from tn_polars.support import expression_shape, UNKNOWN

    assert expression_shape(pl.col("x").quantile(pl.col("q"))) == UNKNOWN
    assert expression_shape(pl.col("x").quantile(pl.lit(pl.Series([0.25, 0.75])))) == UNKNOWN
