# Installing TN

The protocol package includes the native Rust library. Install the adapters for table operations or the model client for TN-Llama. Offline archives include the CPU server and its dependencies.

## Python packages

Use standard CPython 3.12, 3.13 or 3.14. Create a virtual environment with the interpreter you intend to run. These commands use 3.13.

| Platform | Create | Activate |
| --- | --- | --- |
| Windows | `py -3.13 -m venv .venv` | `.\.venv\Scripts\Activate.ps1` |
| Linux or macOS | `python3.13 -m venv .venv` | `. .venv/bin/activate` |

```sh
python -m pip install --upgrade pip
python -m pip install "tn-proto==2026.12.31"
python -m pip check
python -c "import tn; print(tn.__version__)"
```

The last command prints `2026.12.31`. Run [the addition example](../examples/add.py) from the repository root to verify a signed reply.

## Adapter installation

PyPI supplies `tn-proto`. The [release file](https://github.com/cyaxios/tn-proto/releases/download/v2026.12.31/tn-adapters-2026.12.31.txt) gives pip the GitHub URL and SHA-256 checksum of each adapter wheel. Use `-r` to install the whole set. The optional extras below add the OpenAI client, release cards and Delta Lake.

```sh
python -m pip install -r https://github.com/cyaxios/tn-proto/releases/download/v2026.12.31/tn-adapters-2026.12.31.txt "tn-llama-client[openai]" "tn-polars[cards,delta]"
python -m pip check
```

For a single integration, use the same file with `-c` and name the package. For example, this installs DuckDB support and its catalog dependency.

```sh
python -m pip install -c https://github.com/cyaxios/tn-proto/releases/download/v2026.12.31/tn-adapters-2026.12.31.txt tn-duckdb
```

Choose the package that fits the operation.

| Operation | Package after `-c` and the release file | Import |
| --- | --- | --- |
| Sign, verify, calculate, release or settle a SQLite request | `tn-proto==2026.12.31` | `tn` |
| Locate a signed dataset edition | `tn-catalog==2026.12.31` | `tn_catalog` |
| Query signed tables | `tn-duckdb==2026.12.31` | `tn_duckdb` |
| Store sealed publications via PostgreSQL or Supabase | `tn-postgres==2026.12.31` | `tn_postgres` |
| Run governed Polars calculations | `tn-polars==2026.12.31` | `tn_polars` |
| Call a TN-Llama server | `"tn-llama-client[openai]==2026.12.31"` | `tn_llama_client` |

The [signed Polars guide](../tn-proto/python/examples/polars_guide/README.md) loads tables through the catalog. Install both packages before running it from the source tree.

```sh
python -m pip install -c https://github.com/cyaxios/tn-proto/releases/download/v2026.12.31/tn-adapters-2026.12.31.txt tn-polars tn-catalog
python tn-proto/python/examples/polars_guide/governed.py
```

Install `"tn-polars[cards,delta]==2026.12.31"` for release cards and Delta Lake. For [the local chat example](../tn-llama/README.md#local-example) and `reply.tn`, install the client from this checkout with `python -m pip install "./tn-llama[openai]"` in the active environment. The model client connects to an existing server. To host one, use a platform archive and supply the model, keys and [runtime configuration](../tn-llama/README.md#cpu-server).

## Offline installations

Download the archive for the machine that will run TN and the matching `.sha256` file from [TN 2026.12.31](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31). The published archives listed below require CPython 3.12. For an archive with a runtime suffix, match `cp312`, `cp313` or `cp314` to 3.12, 3.13 or 3.14 respectively. Use the full archive name in the commands below. Each installer checks the file hashes, creates a new `.venv` and tests a signed exchange.

| System | Archive | Installer |
| --- | --- | --- |
| Windows x64 | `TN-2026.12.31-windows-x64.zip` | `install.ps1` |
| Linux x86-64 | `TN-2026.12.31-linux-x86_64.tar.gz` | `install.sh` |
| macOS Apple silicon | `TN-2026.12.31-macos-arm64.tar.gz` | `install.sh` |
| macOS Intel | `TN-2026.12.31-macos-x86_64.tar.gz` | `install.sh` |

### Windows

In PowerShell, put the matching 64-bit interpreter on PATH or pass its path to `./install.ps1 -Python`. The offline installer starts TN-Llama, which requires the Microsoft Visual C++ x64 Redistributable with the OpenMP runtime. Compare the printed digest with the downloaded checksum before extraction.

```powershell
$name = "TN-2026.12.31-windows-x64"
Get-FileHash "$name.zip" -Algorithm SHA256
Get-Content "$name.zip.sha256"
Expand-Archive "$name.zip" -DestinationPath .
Set-Location $name
./install.ps1
./.venv/Scripts/python.exe tn-proto/python/examples/governed_hello.py
```

For model hosting, follow the [TN-Llama CPU server instructions](https://github.com/cyaxios/tn-proto/blob/main/tn-llama/README.md#cpu-server). The short launch command in the ZIP omits required authentication and server options.

The Windows archive includes the [DuckDB walkthrough](../tn-duckdb/walkthrough.html) inside `tn-src.zip` at `tn-src/tn-duckdb/walkthrough.html`.

### Linux and macOS

Use the name from the table for your CPU. The interpreter must include `venv` and pip. Set `PYTHON` to its path to override the installer default. These commands use Linux x86-64. On macOS replace the value of `name` and use `shasum -a 256 -c "$name.tar.gz.sha256"` for the checksum.

```sh
name=TN-2026.12.31-linux-x86_64
sha256sum -c "$name.tar.gz.sha256"
tar -xzf "$name.tar.gz"
cd "$name"
./install.sh
./.venv/bin/python tn-proto/python/examples/governed_hello.py
```

The signed greeting prints `Hello, world!`. Use [persistent keys](keys.md) to reopen a message after the program exits.

## Platform checks

The protocol wheels cover Windows x64, Linux x86-64 and Arm64 with glibc 2.28 or newer, and macOS 13 or newer on Intel and Apple silicon.

The Linux offline archive includes the CPU server. Use Ubuntu 22.04 with current system libraries or an equivalent distribution providing glibc 2.34 and `GLIBCXX_3.4.30` in libstdc++. The x86-64 CPU servers use AVX2, F16C and FMA instructions.

On Intel Macs the offline archive includes a compiled cryptography dependency. A pip source build may require the Xcode command line tools, Rust and OpenSSL.

If pip starts a Rust build when you expect a binary, run `python -m pip debug --verbose` and compare the interpreter, architecture and platform tags with the release files. To require a prebuilt protocol wheel, add `--only-binary tn-proto` to the install command.
