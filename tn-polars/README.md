# TN-Polars

A Polars filter decides which rows contribute to a result. In this query, changing an account's eligibility can change the total even though the report contains only the balance.

```python
import polars as pl

def eligible_total(accounts):
    return (
        accounts.filter(pl.col("eligible"))
        .select(pl.col("balance").sum().alias("total_cents"))
    )
```

Pass a governed frame to the same function. TN-Polars tracks `balance` as a value source and `eligible` as a selection source. When you release the total, the policy evaluator checks both columns for the intended audience.

The [signed tables example](../tn-proto/python/examples/polars_guide/README.md) loads the active editions from Unity Catalog, joins balances with a separate eligibility table and verifies the signed report.

## Local tests

With Python 3.12, install the TN-Proto wheel from the same release. Set `TN_POLARS_OPA` to the OPA executable or put `opa` on your path. OPA compiles the policies to WebAssembly. TN-Polars supplies column sources, selection inputs and aggregate counts to TN's shared Rust runtime. The runtime evaluates the compiled rules locally. Loading an approved compiled policy requires only the matching TN wheels and their dependencies.

```sh
python -m pip install ".[test]"
python -m pytest -q
```
