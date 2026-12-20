"""Verify the installed versions and a cross-session encrypted round trip."""

from importlib import metadata
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def check_packages(version):
    for name in ("tn-proto", "tn-llama-client"):
        if metadata.version(name) != version:
            raise RuntimeError(f"{name} does not match {version}")
    import tn
    import tn_llama_client.clients

    if tn.Session is not tn._native.governed.Session:
        raise RuntimeError("Expected the native governed session.")
    if hasattr(tn._native, "core") or any(hasattr(tn, n) for n in ("init", "seal", "unseal", "read")):
        raise RuntimeError("Unexpected exports in the installed SDK.")
    if not Path(tn._native.__file__).is_relative_to(sys.prefix):
        raise RuntimeError("The extension must load from this installation.")


def run(root, *args):
    result = subprocess.run([sys.executable, "-E", "-s", "-B", root / args[0], *args[1:]],
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def main():
    root = Path(__file__).resolve().parent
    version = (root / "VERSION").read_text().strip()
    with TemporaryDirectory() as temp:
        for key in list(os.environ):
            if key.startswith("TN_"):
                del os.environ[key]
        os.environ.update(TN_STATE_DIR=temp, TN_GOVERNANCE_CACHE="on",
                          TN_GOVERNANCE_LAYOUT="split", TN_GOVERNANCE_ENCODING="zstd")
        check_packages(version)
        example = root / "example"
        path = Path(temp) / "keys"
        run(example, "setup.py", path, "--cipher", "btn")
        run(example, "hello_btn.py", path, "publish")
        if run(example, "hello_btn.py", path, "read") != "Hello, world!":
            raise RuntimeError("BTN round trip failed.")
    print(f"Verified TN {version} and a signed, encrypted BTN exchange.")


if __name__ == "__main__":
    main()
