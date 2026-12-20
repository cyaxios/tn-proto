"""Build TN for Windows x64 with Python 3.12. Run from the repository root."""

import os
from pathlib import Path
import subprocess
import sys

from wheels import portable_wheel

ROOT = Path(__file__).resolve().parents[1]
PROTO = ROOT / "tn-proto"
LLAMA = ROOT / "tn-llama"
OUT = ROOT / "build"
TARGET = OUT / "target"
WHEELS = OUT / "wheels"
PYTHON = OUT / "env/Scripts/python.exe"


def run(*args, cwd=ROOT, **options):
    return subprocess.run(args, cwd=cwd, check=True, **options)


def environment():
    if sys.platform != "win32" or sys.version_info[:2] != (3, 12):
        raise SystemExit("Use CPython 3.12 on Windows x64.")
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


def python_packages():
    run("uv", "venv", "--python", sys.executable, OUT / "env")
    run("uv", "pip", "install", "--python", PYTHON, "hatchling>=1.27,<2")
    run("maturin", "build", "--release", "--locked", "--interpreter",
        sys.executable, "--out", WHEELS, cwd=PROTO / "python")
    run(PYTHON, "-m", "hatchling", "build", "-t", "wheel", "-d", WHEELS, cwd=LLAMA)
    for wheel in WHEELS.glob("*.whl"):
        portable_wheel(wheel, ROOT)
    run(sys.executable, "-m", "pip", "download", "--only-binary=:all:", "--no-deps",
        "--dest", OUT / "deps", "-r", ROOT / "requirements-win-x64.txt")
    run("uv", "pip", "install", "--python", PYTHON, "--no-index",
        "--find-links", OUT / "deps", *sorted(WHEELS.glob("*.whl")))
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
    server()
    python_packages()


if __name__ == "__main__":
    main()
