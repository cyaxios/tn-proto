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

The Python workflow builds the Rust extension with Maturin and the matching Python adapters with Hatchling. It checks package contents, installs the wheels, runs signed exchanges and exercises the SDK and TN-Llama client tests. The Linux x86-64 job also builds and installs the source distribution.

The server workflow builds the CPU executable from the pinned llama.cpp source and TN integration. It checks dynamic library dependencies, the TN version and the embedded policy. Model weights and service credentials come from the operator.

Use the successful run IDs as `WHEELS` and `SERVERS` in your shell. Confirm both runs used the intended version. These commands check distributions and build archives without publishing.

```sh
gh workflow run publish-python.yml --ref main -f wheels="$WHEELS" -f target=check
gh workflow run package-unix.yml --ref main -f wheels="$WHEELS" -f servers="$SERVERS"
```

The packaging jobs check the native dependencies against the lock file and extract each finished archive into an empty directory. The installer verifies hashes, installs from local wheels and exercises the packaged examples and server. Match each archive to its SHA-256 file before uploading both to the tagged GitHub release.

## Windows x64 archive

Use a clean checkout of the tag with CPython 3.12 x64, PowerShell 7, Visual Studio C++ Build Tools, CMake, Ninja, Git, Rust MSVC 1.88 or newer, uv and Maturin. Set `TN_OPA` to the OPA compiler and `TN_TEST_POSTGRES_DSN` to a disposable loopback database with permission to create test schemas and temporary roles.

```powershell
python scripts/build.py
python scripts/test.py
python scripts/package.py
```

Verify the ZIP and checksum in `dist` with a fresh [offline installation](install.md#windows). The test suite runs with inline governance and with the split policy cache.

## PyPI publication

Review the files and SHA-256 digests from the check run. The publication job uses the GitHub `pypi` environment and the `PYPI_API_TOKEN` secret. The token needs publication rights for the selected projects.

```sh
gh workflow run publish-python.yml --ref main -f wheels="$WHEELS" -f target=protocol
```

Wait for the protocol package to appear on PyPI. Install its pinned version in a fresh environment and run the [balance check](../tn-proto/python/README.md). Then publish the adapters from the same wheel run.

```sh
gh workflow run publish-python.yml --ref main -f wheels="$WHEELS" -f target=adapters
```

After publication, verify clean PyPI installs on each platform. The workflow compares downloaded wheel digests with the checked artifacts, runs `python -m pip check` and exercises signed messages and adapters.

```sh
gh workflow run verify-python.yml --ref main -f wheels="$WHEELS"
```
