"""Build TN for Windows x64 with the selected CPython interpreter. Run from the repository root."""

import os
from pathlib import Path
import subprocess
import sys

from check import PACKAGES, PYTHON_VERSION, requirements, windows_python
from wheels import portable_wheel

ROOT = Path(__file__).resolve().parents[1]
PROTO = ROOT / "tn-proto"
LLAMA = ROOT / "tn-llama"
OUT = Path(os.environ.get("TN_BUILD_DIR", ROOT / "build")).resolve()
TARGET = OUT / "target"
WHEELS = OUT / "wheels"
PYTHON = OUT / "env/Scripts/python.exe"
LOCK = ROOT / "requirements-win-x64.txt"
VERSION = (ROOT / "VERSION").read_text().strip()


def run(*args, cwd=ROOT, **options):
    return subprocess.run(args, cwd=cwd, check=True, **options)


def environment():
    marker = OUT / "PYTHON"
    windows_python(marker.read_text().strip() if marker.exists() else None)
    os.environ.update(
        CARGO_TARGET_DIR=str(TARGET),
        PYO3_PYTHON=sys.executable,
        CARGO_PROFILE_RELEASE_LTO="thin",
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS="8",
        CARGO_PROFILE_TEST_DEBUG="0",
        CARGO_PROFILE_DEV_DEBUG="0",
        PYTHONDONTWRITEBYTECODE="1",
    )
    os.environ.setdefault("CARGO_BUILD_JOBS", "6")


def build_wheels():
    builder = OUT / "builder"
    run("uv", "venv", "--python", sys.executable, builder)
    python = builder / "Scripts/python.exe"
    run("uv", "pip", "install", "--python", python, "hatchling>=1.27,<2")
    run("maturin", "build", "--release", "--locked", "--interpreter",
        sys.executable, "--out", WHEELS, cwd=PROTO / "python")
    for name in PACKAGES:
        if name == "tn-proto":
            continue
        project = LLAMA if name == "tn-llama-client" else ROOT / name
        run(python, "-m", "hatchling", "build", "-t", "wheel", "-d", WHEELS, cwd=project)
    for wheel in WHEELS.glob("*.whl"):
        portable_wheel(wheel, ROOT)


def python_packages():
    build_wheels()
    run(sys.executable, "-I", "-m", "pip", "download", "--only-binary=:all:", "--no-deps",
        "--dest", OUT / "deps", "--require-hashes", "-r", LOCK)
    run("uv", "venv", "--python", sys.executable, OUT / "env")
    install = ["uv", "pip", "install", "--python", PYTHON, "--no-index"]
    run(*install, "--find-links", OUT / "deps", "--require-hashes", "-r", LOCK)
    run(*install, "--find-links", WHEELS, *requirements(VERSION))
    run("uv", "pip", "check", "--python", PYTHON)


def server():
    log = OUT / "runtime.log"
    with log.open("wb") as stream:
        run("cargo", "rustc", "--release", "--locked", "-p", "tn-runtime", "--lib",
            "--", "--print", "native-static-libs", cwd=LLAMA, stdout=stream, stderr=stream)
    source = OUT / "vendor-source"
    run("pwsh", "-NoProfile", "-File", ROOT / "scripts/extract.ps1", "-Source", source)
    run("pwsh", "-NoProfile", "-File", ROOT / "scripts/server.ps1", "-Source", source,
        "-Target", TARGET, "-Build", OUT / "standalone", "-NativeLog", log)


def main():
    environment()
    WHEELS.mkdir(parents=True)
    (OUT / "PYTHON").write_text(PYTHON_VERSION + "\n")
    server()
    python_packages()


if __name__ == "__main__":
    main()
