"""Verify an offline TN installation and exercise its embedded policy runtime."""

from importlib import import_module, metadata
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory

WINDOWS_MINORS = ("3.12", "3.13", "3.14")
PYTHON_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"
PACKAGES = {
    "tn-proto": "",
    "tn-llama-client": "[openai]",
    "tn-catalog": "",
    "tn-polars": "[cards,delta]",
    "tn-duckdb": "",
    "tn-postgres": "",
}


def windows_python(required=None):
    if (sys.implementation.name != "cpython" or PYTHON_VERSION not in WINDOWS_MINORS
            or sysconfig.get_platform() != "win-amd64" or sysconfig.get_config_var("Py_GIL_DISABLED")):
        raise SystemExit(f"Use standard CPython {', '.join(WINDOWS_MINORS)} on Windows x64.")
    if required is not None and required != PYTHON_VERSION:
        raise SystemExit(f"This package requires CPython {required}, found {PYTHON_VERSION}.")
    # Polars identifies the CPU family through platform.machine() before probing CPUID.
    os.environ.setdefault("PROCESSOR_ARCHITECTURE", "AMD64")


def requirements(version):
    return [f"{name}{extras}=={version}" for name, extras in PACKAGES.items()]


def check_packages(version):
    for name in PACKAGES:
        if metadata.version(name) != version:
            raise RuntimeError(f"{name} does not match {version}")
        module = import_module("tn" if name == "tn-proto" else name.replace("-", "_"))
        if not Path(module.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
            raise RuntimeError(f"{name} must load from this installation.")
    for module in ("openai", "httpx", "c2pa", "PIL", "deltalake", "duckdb", "polars", "psycopg", "psycopg_binary"):
        import_module(module)
    import tn

    if tn.Session is not tn._native.governed.Session:
        raise RuntimeError("Expected the native governed session.")
    if hasattr(tn._native, "core") or any(hasattr(tn, n) for n in ("init", "seal", "unseal", "read")):
        raise RuntimeError("Unexpected exports in the installed SDK.")
    if not Path(tn._native.__file__).is_relative_to(sys.prefix):
        raise RuntimeError("The extension must load from this installation.")


def run(script, *args):
    result = subprocess.run([sys.executable, "-X", "utf8", "-E", "-s", "-B", script, *args],
                            check=True, stdout=subprocess.PIPE, encoding="utf8", timeout=90)
    return result.stdout.strip()


def check_postgres():
    from tn.policy import OpaEvaluator
    from tn_postgres import Postgres
    from tn_postgres.access import RULES, RULES_SHA256

    OpaEvaluator.from_file(RULES, sha256=RULES_SHA256, entrypoint="tn/postgres/decision")
    if not callable(Postgres.store):
        raise RuntimeError("PostgreSQL sealed storage unavailable.")


def check_examples(root):
    examples = root / "tn-proto/python/examples"
    persistent = examples / "persistent_keys"
    with TemporaryDirectory() as temp:
        os.environ["TN_STATE_DIR"] = temp
        for mode in ("default", "split"):
            if mode == "split":
                os.environ.update(TN_GOVERNANCE_CACHE="on", TN_GOVERNANCE_LAYOUT="split")
            path = Path(temp) / mode
            run(persistent / "setup.py", path, "--cipher", "btn")
            run(persistent / "hello_btn.py", path, "publish")
            if run(persistent / "hello_btn.py", path, "read") != "Hello, world!":
                raise RuntimeError(f"BTN round trip failed in {mode} mode.")
        if run(examples / "governed_outbox.py") != (
            "One committed credit and the same signed receipt after restart."
        ):
            raise RuntimeError("SQLite settlement failed.")
        run(examples / "polars_guide/governed.py")
        run(root / "tn-duckdb/examples/quickstart.py")


def check_server(path, version):
    banner = subprocess.check_output([path, "--version"], stderr=subprocess.STDOUT, timeout=30)
    if not banner.startswith(f"TN-Llama {version} ".encode()):
        raise RuntimeError(f"Expected TN-Llama {version}. Received {banner[:160]!r}")


def main():
    root = Path(__file__).resolve().parent
    windows_python((root / "PYTHON").read_text().strip())
    version = (root / "VERSION").read_text().strip()
    if sys.argv[1:] == ["--requirements"]:
        print(*requirements(version), sep="\n")
        return
    for key in list(os.environ):
        if key.startswith("TN_"):
            del os.environ[key]
    check_packages(version)
    check_postgres()
    check_examples(root)
    check_server(root / "bin/tn-llama.exe", version)
    print(f"Verified TN {version}, encrypted BTN exchange and SQLite settlement with OPA.")


if __name__ == "__main__":
    main()
