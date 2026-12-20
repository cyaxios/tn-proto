# TN 2026.12.20

TN-Proto signs and encrypts governed data in Rust. The Python SDK exposes the same operations through `tn.Session`. TN-Llama uses the Rust library to admit requests and release replies.

## Install on Windows x64

Extract the release ZIP. With 64-bit CPython 3.12 on PATH, run these commands in PowerShell from the extracted folder.

```powershell
./install.ps1
$python = ".venv/Scripts/python.exe"
& $python example/setup.py ./greeting --cipher btn
& $python example/hello_btn.py ./greeting publish
& $python example/hello_btn.py ./greeting read
```

The installer checks the files, installs the two TN wheels and their dependencies offline, and tests an encrypted exchange. The last command prints `Hello, world!`. The greeting directory contains the example keys.

## Reuse governance locally

By default, a message contains its compressed governance and the cache is off. To cache individual policies, set these variables before starting each application.

```powershell
$env:TN_GOVERNANCE_LAYOUT = "split"
$env:TN_GOVERNANCE_CACHE = "on"
```

Each session can send and receive. A reader checks the signature and governance binding before reusing a matching local policy. The message supplies the encrypted sections for cache misses. No network lookup is required.

## Run TN-Llama

Set `TN_LLAMA_CONFIG` to the path of your runtime configuration file. Supply a GGUF model for the CPU server.

```powershell
$env:TN_LLAMA_CONFIG = (Resolve-Path ./runtime.json).Path
./bin/tn-llama.exe -m ./model.gguf --host 127.0.0.1 --port 8080
```

## Build from source

Clone `tn.bundle` with Git or use the tagged repository. The Rust API is in `tn-proto/rust-sdk`, the Python SDK and examples are in `tn-proto/python`, and the server integration and client are in `tn-llama`.

Use a fresh checkout with PowerShell 7, Visual Studio C++ Build Tools, CMake, Ninja, Git, Rust with the MSVC toolchain, CPython 3.12, uv and maturin. The build uses the pinned llama.cpp sources in `vendor` and downloads build dependencies when needed.

```powershell
python scripts/build.py
python scripts/test.py
python scripts/package.py
```

Packaging requires a clean checkout at the release tag. The ZIP and its SHA-256 checksum appear in `dist`.
