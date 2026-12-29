"""Install and check the offline TN distribution on Linux or macOS."""

from argparse import ArgumentParser
import hashlib
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import sysconfig

ROOT = Path(__file__).resolve().parent
PLATFORMS = ("linux-x86_64", "macos-arm64", "macos-x86_64")


def runtime():
    major, minor = sys.version_info[:2]
    if (sys.implementation.name != "cpython" or (major, minor) not in {(3, 12), (3, 13), (3, 14)}
            or sysconfig.get_config_var("Py_GIL_DISABLED")):
        raise SystemExit("Use standard CPython 3.12, 3.13 or 3.14 with venv and pip.")
    return f"{major}.{minor}"


def check_platform(expected, required=None):
    active = runtime()
    if required is not None and required != active:
        raise SystemExit(f"This archive requires CPython {required}. Found {active}.")
    system = "macos" if sys.platform == "darwin" else sys.platform
    actual = f"{system}-{platform.machine()}"
    if expected not in PLATFORMS or expected != actual:
        raise SystemExit(f"The {expected} release requires a matching interpreter. Found {actual}.")


def verify_files(root):
    verified = set()
    for line in (root / "SHA256SUMS").read_text(encoding="utf8").splitlines():
        digest, name = line.split("  ", 1)
        path = root / name
        if name in verified or path.resolve() != path or not path.is_relative_to(root):
            raise ValueError(f"Unexpected release path {name}")
        with path.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                raise ValueError(f"SHA-256 mismatch for {name}")
        verified.add(name)
    required = {"check.py", "check_unix.py", "VERSION", "PLATFORM", "PYTHON", "requirements.txt",
                "bin/tn-llama", "install.sh"}
    if required - verified:
        raise ValueError("Incomplete release manifest")
    for folder in ("wheels", "deps"):
        for entry in (root / folder).iterdir():
            if entry.suffix != ".whl" or entry.relative_to(root).as_posix() not in verified:
                raise ValueError(f"Unexpected wheel entry {entry.name}")


def install(destination):
    if destination.exists() or destination.is_symlink():
        raise SystemExit(f"Choose an unused directory. {destination} already exists.")
    subprocess.run([sys.executable, "-I", "-m", "venv", destination], check=True)
    python = destination / "bin/python"
    pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
    env = dict(os.environ, PIP_CONFIG_FILE=os.devnull)
    subprocess.run([*pip, "install", "--no-index", "--only-binary=:all:", "--no-cache-dir",
                    "--find-links", ROOT / "wheels", "--find-links", ROOT / "deps",
                    "--require-hashes", "-r", ROOT / "requirements.txt"], check=True, env=env)
    subprocess.run([*pip, "check"], check=True, env=env)
    subprocess.run([python, "-I", "-B", __file__, "verify"], check=True)
    print(f"Use {python} to run TN applications.")


def verify_install():
    if sys.prefix == sys.base_prefix:
        raise SystemExit("Run verification with the Python interpreter in the installed environment.")
    for key in list(os.environ):
        if key.startswith("TN_"):
            del os.environ[key]
    version = (ROOT / "VERSION").read_text().strip()
    checks = runpy.run_path(str(ROOT / "check.py"))
    checks["check_packages"](version)
    checks["check_postgres"]()
    checks["check_examples"](ROOT)
    checks["check_server"](ROOT / "bin/tn-llama", version)
    print(f"Verified TN {version}, encrypted BTN, SQLite, Polars, DuckDB and TN-Llama.")


def main():
    parser = ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("install").add_argument("destination", nargs="?", type=Path, default=ROOT / ".venv")
    modes.add_parser("verify")
    args = parser.parse_args()
    verify_files(ROOT)
    check_platform((ROOT / "PLATFORM").read_text().strip(), (ROOT / "PYTHON").read_text().strip())
    if args.mode == "install":
        install(args.destination.absolute())
    else:
        verify_install()


if __name__ == "__main__":
    main()
