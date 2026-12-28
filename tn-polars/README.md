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

For signed frames, use `release_tn` to preserve every contributing contract. A standalone frame can use `governed_handoff`. If a refused release permits a warning, the configured directive must match the policy and the compliance endpoint must respond directly with HTTP 2xx. A queued notification leaves the release blocked.

## Local tests

Run `./install.ps1` in the Windows release folder to install the [Polars guide](../tn-proto/python/examples/polars_guide/README.md) dependencies. The bundled OPA module reads the current policy data for each edition. For custom Rego and the source tests, set `TN_OPA` to the OPA compiler or put `opa` on your path. TN-Polars supplies column sources, selection inputs and aggregate counts to TN's shared Rust runtime. The runtime evaluates the compiled rules locally. Loading an approved compiled policy requires only the matching TN wheels and their dependencies.

For development, run these commands in the source checkout under `tn-polars` with the matching TN-Proto wheel installed.

```sh
python -m pip install ".[test]"
python -m pytest -q
```

## Release card verification

A release card identifies a file by its SHA-256 digest. Supply the issuer’s CA certificate from trusted application settings. The reader verifies the signed card before returning its assertion. Match the assertion to the file you received.

```python
from hashlib import file_digest
from pathlib import Path
from tn_polars.c2pa_card import read_release_card

roots = Path("issuer-ca.pem").read_text(encoding="ascii")
claim = read_release_card("release.png", trust_anchors=roots)
with open("report.parquet", "rb") as report:
    if file_digest(report, "sha256").hexdigest() != claim["file_sha256"]:
        raise ValueError("The file differs from the signed release")
```
