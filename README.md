# TN 2026.12.31

A reviewer needs a portfolio total. The analyst can read the fund and pension balances. The reviewer should receive the total together with the policies and signed references that explain where it came from.

```python
def summarize(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total_cents": total}))
```

The [portfolio example](tn-proto/python/examples/portfolio_arithmetic.py) configures each peer as both analyst and reviewer. TN verifies the signatures, opens permitted fields and tracks the two sources through addition. The workflow checks the proposed fields and destination before signing the reply. The reviewer reconciles 3,900 cents with the ledger.

## Windows x64 installation

Extract the release ZIP. In PowerShell, run these commands from the extracted directory with 64-bit CPython 3.12 on PATH.

```powershell
./install.ps1
$python = ".venv/Scripts/python.exe"
& $python tn-proto/python/examples/portfolio_arithmetic.py
& $python tn-proto/python/examples/governed_types/statement.py
& $python tn-proto/python/examples/governed_outbox.py
```

The installer checks file hashes, installs the matched wheels offline and verifies an encrypted exchange and a SQLite settlement. The examples create local keys for the run. The [statement](tn-proto/python/examples/governed_types/README.md) shows how formatting a balance as text adds the signed heading to its sources.

## Policy actions

In the [SQLite example](tn-proto/python/examples/governed_outbox.py), the application calls `ledger.apply(request)`. A shared Rust runtime evaluates compiled Open Policy Agent rules. The adapter checks the destination and fields, writes the credit and verifies the stored amount before commit. Retrying the same request returns the signed receipt.

| Integration | Where to start |
| --- | --- |
| [Unity Catalog](tn-catalog/README.md) | Configure the catalog location and trusted signer. Resolve the signed edition before opening its table. |
| [DuckDB](tn-duckdb/README.md) | Query sales by product. The public report applies the minimum group size, rounding and source credit. |
| [PostgreSQL and Supabase](tn-postgres/README.md) | Store sealed publications in a private schema through a direct PostgreSQL connection. Run approved aggregates locally. |
| [Polars](tn-polars/README.md) | Track eligibility and balance columns through filters and aggregations. |
| [TN-Llama](tn-llama/README.md) | Attach a signed report to the OpenAI client and use Chat Completions or Responses. |

The [integration guide](INTEGRATIONS.md) covers enforcement at plaintext boundaries. The bundled rules run locally. Compiling custom Rego requires OPA 1.x.

## Compressed governance

TN compresses governance with Zstandard before encryption. Each message contains its policies. To reuse individual verified rules, configure both applications before opening sessions.

```powershell
$env:TN_GOVERNANCE_LAYOUT = "split"
$env:TN_GOVERNANCE_CACHE = "on"
```

Each peer checks the signature and binding on each receipt. A matching cached rule saves decryption and decompression of that rule. A miss uses the encrypted section in the message. Admission still runs for the requested use. The default layout is inline with caching off.

## CPU model server

Supply a GGUF model and a [TN-Llama configuration](tn-llama/README.md).

```powershell
$env:TN_LLAMA_CONFIG = (Resolve-Path ./runtime.json).Path
./bin/tn-llama.exe -m ./model.gguf --host 127.0.0.1 --port 8080
```

## Source build and verification

The ZIP includes the source snapshot in `tn-src.zip`. To reproduce the release, use a clean checkout of `v2026.12.31`. Install PowerShell 7, Visual Studio C++ Build Tools, CMake, Ninja, Git, Rust MSVC 1.88 or newer, CPython 3.12 x64, uv and maturin. Set `TN_OPA` to the OPA compiler and `TN_TEST_POSTGRES_DSN` to a disposable loopback database with permission to create test schemas and temporary database roles.

```powershell
python scripts/build.py
python scripts/test.py
python scripts/package.py
```

The package and its SHA-256 checksum appear in `dist`.
