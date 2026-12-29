# Building and verifying a TN release

The [release](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31) groups the CPU servers, offline installers and Python distributions under `2026.12.31`. See [installation](install.md) to run TN. These instructions are for maintainers.

## Source and version

`VERSION` supplies the release number. The [tagged source](https://github.com/cyaxios/tn-proto/tree/v2026.12.31) fixes the protocol, SDK, adapters, compiled policies and TN-Llama implementation. Each offline archive includes the source in `tn-src.zip` and records its Git commit in `COMMIT`. Linux and macOS archives also record the installer and documentation revision in `PACKAGING_COMMIT`.

The packaging workflows run on [main](https://github.com/cyaxios/tn-proto/tree/main/.github/workflows). They check out the version tag separately. This lets distribution metadata, installation tests and documentation evolve while the implementation stays fixed. A runtime or dependency change requires a new version and tag.

## Python distributions and Unix servers

From the repository root, start the independent builds with GitHub CLI.

```sh
gh workflow run release-python.yml --ref main
gh workflow run release-servers.yml --ref main
gh run list --workflow release-python.yml
gh run list --workflow release-servers.yml
```

The distribution workflow builds one stable ABI wheel per platform and a matching set of adapters. Separate jobs install those files on standard CPython 3.12, 3.13 and 3.14. Each job checks dependencies and runs signed exchanges. The Linux x86-64 build also tests the source distribution.

The server workflow builds the CPU executable from the pinned llama.cpp source and TN integration. It checks dynamic library dependencies, the TN version and the embedded policy. Model weights and service credentials come from the operator.

Use the successful run IDs as `WHEELS` and `SERVERS` in your shell. Confirm both runs used the intended version. These commands check distributions and build archives without publishing.

```sh
gh workflow run publish-python.yml --ref main -f wheels="$WHEELS" -f target=check
gh workflow run package-unix.yml --ref main -f wheels="$WHEELS" -f servers="$SERVERS"
```

The offline builds resolve the pinned dependencies separately for each interpreter. Archive names include `cp312`, `cp313` or `cp314`. The installer checks the `PYTHON` file against the running interpreter before creating an environment. The Unix jobs extract and test each archive in an empty directory. The installer verifies hashes, installs from local wheels and exercises the packaged examples and server. Match each archive to its SHA-256 file before uploading both to the tagged GitHub release.

## Windows x64 archive

Use a clean checkout of the release tag with standard CPython 3.12, 3.13 or 3.14 x64, PowerShell 7, Visual Studio C++ Build Tools, CMake, Ninja, Git, Rust MSVC 1.88 or newer, uv and Maturin. Set `TN_OPA` to the OPA compiler and `TN_TEST_POSTGRES_DSN` to a disposable loopback database with permission to create test schemas and temporary roles.

Keep the same interpreter for every step. Set a separate build directory for each runtime.

```powershell
$minor = python -c "import sys; print(sys.version_info.minor)"
$env:TN_BUILD_DIR = Join-Path $PWD "build/cp3$minor"
python scripts/build.py
python scripts/test.py
python scripts/package.py
```

Verify the ZIP and checksum in `dist` with a fresh [offline installation](install.md#windows). The test suite runs with inline governance and with the split policy cache.

## PyPI publication

Review the files and SHA-256 digests from the check run. The protocol job uses the GitHub `pypi` environment and a `PYPI_API_TOKEN` scoped to `tn-proto`. The adapter job uses PyPI Trusted Publishing.

```sh
gh workflow run publish-python.yml --ref main -f wheels="$WHEELS" -f target=protocol
```

Wait for the protocol package to appear on PyPI. Install its pinned version in a fresh environment and run the [signed addition example](../examples/add.py). Before the first upload of each adapter, register a [pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) in the intended PyPI account. Use the project names `tn-catalog`, `tn-duckdb`, `tn-llama-client`, `tn-polars` and `tn-postgres`. Each entry uses GitHub owner `cyaxios`, repository `tn-proto`, workflow `publish-python.yml` and environment `pypi`.

Publish the adapters from the same wheel run once all entries are registered.

```sh
gh workflow run publish-python.yml --ref main -f wheels="$WHEELS" -f target=adapters
```

The [GitHub adapter installer](install.md#adapter-installation) uses the five verified pure Python wheels as release assets. Each adapter line in `tn-adapters-2026.12.31.txt` pins the direct wheel URL with its SHA-256 digest. Verify those installs with `adapters=release`. After publishing all projects to PyPI, select `adapters=pypi` to check the index alone. The workflow compares downloaded wheel digests with the checked artifacts, runs `python -m pip check` and exercises signed messages and adapters.

```sh
gh workflow run verify-python.yml --ref main -f wheels="$WHEELS" -f adapters=release
```
