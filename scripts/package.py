"""Create one offline release archive from a clean, tagged checkout."""

import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

from check import PACKAGES, PYTHON_VERSION, WINDOWS_MINORS, check_server, windows_python
from wheels import check_python_requirement

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
TAG = "v" + VERSION
NAME = f"TN-{VERSION}-windows-x64-cp{PYTHON_VERSION.replace('.', '')}"
POLICIES = {
    "tn-polars": ("tn-polars", "tn_polars/tn_polars"),
    "tn-catalog": ("tn-catalog", "tn_catalog/access"),
    "tn-duckdb": ("tn-duckdb", "tn_duckdb/aggregate"),
    "tn-llama-client": ("tn-llama/python", "tn_llama_client/render"),
    "tn-postgres": ("tn-postgres", "tn_postgres/store"),
}


def git(*args):
    return subprocess.check_output(["git", "-C", ROOT, *args]).decode().strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_wheel(path):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if len(set(names)) != len(names) or z.testzip():
            raise ValueError(f"Damaged wheel {path.name}")
        record, = (n for n in names if n.endswith(".dist-info/RECORD"))
        metadata = BytesParser().parsebytes(z.read(record[:-6] + "METADATA"))
        check_python_requirement(metadata)
        if metadata["Version"] != VERSION:
            raise ValueError(f"Version mismatch in {path.name}")
        rows = list(csv.reader(io.StringIO(z.read(record).decode())))
        if {row[0] for row in rows} != set(names):
            raise ValueError(f"RECORD mismatch in {path.name}")
        for name, value, size in rows:
            if name == record:
                continue
            data = z.read(name)
            expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            if value != "sha256=" + expected or len(data) != int(size):
                raise ValueError(f"Digest mismatch in {name}")
            if set(Path(name).parts) & {"tests", ".tn", "__pycache__"} or name.endswith(
                (".state", ".mykey", ".mykit", ".private", ".pem", ".key", ".pyc")
            ):
                raise ValueError(f"Unexpected packaged file {name}")
        package = metadata["Name"]
        if package in POLICIES:
            project, stem = POLICIES[package]
            for name in (stem + ".rego", stem + ".wasm"):
                if z.read(name) != (ROOT / project / name).read_bytes():
                    raise ValueError(f"Policy mismatch in {name}")
        return package


def dependency_pins(path, version):
    markers = {f'python_version == "{v}"': v for v in WINDOWS_MINORS}
    locked = {}
    for line in path.read_text().splitlines():
        requirement, expected = line.split(" --hash=sha256:")
        pin, separator, marker = requirement.partition(" ; ")
        if separator and marker not in markers:
            raise ValueError(f"Unexpected dependency marker {marker}")
        if separator and markers[marker] != version:
            continue
        if pin in locked:
            raise ValueError(f"Duplicate dependency {pin}")
        locked[pin] = expected
    return locked


def verify_dependencies(directory):
    locked = dependency_pins(ROOT / "requirements-win-x64.txt", PYTHON_VERSION)
    for path in directory.glob("*.whl"):
        name, version, *_ = path.name.split("-")
        pin = name.lower().replace("_", "-") + "==" + version
        if locked.pop(pin, None) != digest(path):
            raise ValueError(f"Unexpected or damaged dependency {path.name}")
    if locked:
        raise ValueError(f"Missing offline wheels for {', '.join(locked)}")


def validate(build):
    wheels = list((build / "wheels").glob("*.whl"))
    if len(wheels) != len(PACKAGES) or {verify_wheel(p) for p in wheels} != set(PACKAGES):
        raise ValueError(f"Expected matching wheels for {', '.join(PACKAGES)}")
    verify_dependencies(build / "deps")
    server = build / "standalone/bin/llama-server.exe"
    check_server(server, VERSION)
    policy = ROOT / "tn-llama/crates/tn-runtime/src/report_policy.wasm"
    if policy.read_bytes() not in server.read_bytes():
        raise ValueError("TN-Llama lacks the release report policy.")


def stage_guides(dest):
    guides = ("docs", "examples/*.py", "examples/*.md", "tn-proto/python/examples",
              "tn-*/README.md", "tn-duckdb/examples", "tn-duckdb/walkthrough.html",
              "tn-postgres/examples", "tn-proto/LICENSE", "vendor/llama.cpp.LICENSE")
    for name in git("ls-files", "--", *guides).splitlines():
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    for name in ("tn-proto/python/examples/governed_outbox.wasm",
                 "tn-duckdb/examples/quickstart.py", "tn-postgres/examples/quickstart.py"):
        if not (dest / name).is_file():
            raise ValueError(f"Missing example {name}")


def stage(build, dest):
    marker = build / "PYTHON"
    windows_python(marker.read_text().strip() if marker.exists() else None)
    validate(build)
    dest.mkdir(parents=True)
    (dest / "PYTHON").write_text(PYTHON_VERSION + "\n")
    for part in ("deps", "wheels"):
        (dest / part).mkdir()
        for wheel in (build / part).glob("*.whl"):
            shutil.copyfile(wheel, dest / part / wheel.name)
    for name in ("VERSION", "requirements-win-x64.txt", "scripts/install.ps1", "scripts/check.py",
                 "README.md", "AGENTS.md", "llms.txt", "INTEGRATIONS.md"):
        shutil.copyfile(ROOT / name, dest / Path(name).name)
    stage_guides(dest)
    (dest / "bin").mkdir()
    shutil.copyfile(build / "standalone/bin/llama-server.exe", dest / "bin/tn-llama.exe")


def checksums(dest):
    paths = sorted(f for f in dest.rglob("*") if f.is_file())
    lines = [f"{digest(f)}  {f.relative_to(dest).as_posix()}\n" for f in paths]
    (dest / "SHA256SUMS").write_bytes("".join(lines).encode())


def package(build):
    if git("status", "--porcelain") or git("rev-parse", TAG + "^{commit}") != git("rev-parse", "HEAD"):
        raise SystemExit("A clean checkout of the release tag is required.")
    dest = ROOT / "dist" / NAME
    stage(build, dest)
    commit = git("rev-parse", "HEAD")
    source = dest / "tn-src.zip"
    git("archive", "--format=zip", "--prefix=tn-src/", "--output", str(source), commit)
    with zipfile.ZipFile(source) as archive:
        if archive.testzip() or archive.comment.decode() != commit:
            raise ValueError("Source archive verification failed.")
    (dest / "COMMIT").write_bytes((commit + "\n").encode())
    checksums(dest)
    archive = dest.parent / (NAME + ".zip")
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED, compresslevel=5) as z:
        for file in sorted(f for f in dest.rglob("*") if f.is_file()):
            z.write(file, file.relative_to(dest.parent))
    with zipfile.ZipFile(archive) as z:
        if z.testzip():
            raise ValueError("ZIP verification failed.")
    checksum = f"{digest(archive)}  {archive.name}\n"
    (dest.parent / (archive.name + ".sha256")).write_bytes(checksum.encode())
    print(checksum.strip())


if __name__ == "__main__":
    build = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TN_BUILD_DIR", ROOT / "build")
    package(Path(build).resolve())
