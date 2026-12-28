"""Compile reviewed Rego with OPA for use by the embedded TN runtime."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from .policy import OpaEvaluator


def compiler_path() -> str:
    configured = os.getenv("TN_OPA") or os.getenv("TN_POLARS_OPA")
    binary = shutil.which(configured or "opa")
    if binary is None:
        raise RuntimeError("Set TN_OPA to a local OPA 1.x compiler or put opa on PATH")
    return str(Path(binary).resolve())


def compile_opa(source: Path, entrypoint: str, *, data: Path | None = None,
                compiler: str | None = None, bundle: Path | None = None) -> bytes:
    """Build one explicit entrypoint. Verify it loads in TN before returning the module."""
    source = source.resolve(strict=True)
    inputs = [source.name]
    if data is not None:
        data = data.resolve(strict=True)
        inputs.append(str(data))
    with TemporaryDirectory() as directory:
        archive = Path(directory) / "policy.tar.gz"
        subprocess.run(
            [compiler or compiler_path(), "build", "-t", "wasm", "-e", entrypoint,
             "-o", str(archive), *inputs], cwd=source.parent, check=True, timeout=60,
        )
        with tarfile.open(archive, "r:gz") as built:
            module, = (f for f in built if f.isfile() and f.name.lstrip("/") == "policy.wasm")
            with built.extractfile(module) as stream:
                wasm = stream.read()
        OpaEvaluator.from_bytes(wasm, data.read_bytes() if data else b"{}", entrypoint=entrypoint)
        if bundle is not None:
            shutil.copyfile(archive, bundle)
        return wasm


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--entrypoint", required=True)
    args = parser.parse_args()
    if args.source.suffix != ".rego":
        parser.error("expected a .rego source file")
    wasm = compile_opa(args.source, args.entrypoint)
    target = args.source.with_suffix(".wasm")
    target.write_bytes(wasm)
    print(hashlib.sha256(wasm).hexdigest(), target)


if __name__ == "__main__":
    main()
