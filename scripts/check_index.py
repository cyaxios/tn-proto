"""Install the public release into a clean interpreter and compare it with CI artifacts."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlparse
import venv

import check

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()


RELEASE = f"https://github.com/cyaxios/tn-proto/releases/download/v{VERSION}/"


def use_release():
    return os.environ.get("ADAPTER_SOURCE", "release") == "release"


def compare_downloads(report, artifacts):
    expected = set(check.PACKAGES)
    for item in json.loads(report.read_text(encoding="utf8"))["install"]:
        package = item["metadata"]["name"]
        if package not in expected:
            continue
        download = item["download_info"]
        url = urlparse(download["url"])
        filename = Path(url.path).name
        if package != "tn-proto" and use_release():
            trusted = download["url"].split("#")[0] == RELEASE + filename
        else:
            trusted = url.hostname == "files.pythonhosted.org" and url.scheme == "https"
        if not trusted or not filename.endswith(".whl"):
            raise ValueError(f"Unexpected download for {package}")
        matching = sorted(artifacts.glob("wheels-*/" + filename))
        if package != "tn-proto":
            matching = [p for p in matching if p.parent.name == "wheels-linux-x86_64"]
        artifact, = matching
        actual = download["archive_info"]["hashes"]["sha256"]
        if hashlib.sha256(artifact.read_bytes()).hexdigest() != actual:
            raise ValueError(f"Downloaded artifact differs from the verified build for {filename}")
        print(filename, actual)
        expected.remove(package)
    if expected:
        raise ValueError(f"Missing TN downloads: {sorted(expected)}")


def verify():
    check.check_packages(VERSION)
    check.check_postgres()
    for script in ("portfolio_arithmetic", "eligible_balances", "model_request"):
        check.run(ROOT / "tn-proto/python/examples" / f"{script}.py")
    check.check_examples(ROOT)


def install():
    with TemporaryDirectory() as temp:
        path = Path(temp)
        venv.create(temp, with_pip=True)
        python = path / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
        report = path / "install.json"
        constraints = ["-c", RELEASE + f"tn-adapters-{VERSION}.txt"] if use_release() else []
        subprocess.run([*pip, "install", "--upgrade", "pip"], check=True)
        subprocess.run([*pip, "install", "--index-url", "https://pypi.org/simple",
                        "--only-binary", "tn-proto", "--no-cache-dir", "--report", report,
                        *constraints, *check.requirements(VERSION)], check=True)
        compare_downloads(report, ROOT / "artifacts")
        subprocess.run([*pip, "check"], check=True)
        subprocess.run([python, "-B", "-s", __file__, "verify"], check=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["verify"]:
        verify()
    else:
        install()
