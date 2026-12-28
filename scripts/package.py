"""Create one offline release archive from a clean, tagged checkout."""

import base64
import csv
from email.parser import BytesParser
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
TAG = "v" + VERSION
NAME = f"TN-{VERSION}-windows-x64"
PACKAGES = {"tn-proto", "tn-llama-client"}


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
        return metadata["Name"]


def validate(build):
    wheels = list((build / "wheels").glob("*.whl"))
    if len(wheels) != len(PACKAGES) or {verify_wheel(p) for p in wheels} != PACKAGES:
        raise ValueError("Expected matching TN-Proto and TN-Llama client wheels.")
    count = len((ROOT / "requirements-win-x64.txt").read_text().splitlines())
    if len(list((build / "deps").glob("*.whl"))) != count:
        raise ValueError("The offline dependency set is incomplete.")
    server = build / "standalone/bin/llama-server.exe"
    output = subprocess.check_output([server, "--version"], stderr=subprocess.STDOUT)
    if VERSION.encode() not in output:
        raise ValueError("TN-Llama version mismatch.")


def stage_examples(dest):
    examples = Path("tn-proto/python/examples")
    dest.mkdir()
    for name in git("ls-files", "--", (examples / "persistent_keys").as_posix()).splitlines():
        shutil.copyfile(ROOT / name, dest / Path(name).name)
    for name in ("README.md", "_portfolio.py", "portfolio_reply.py", "portfolio_join.py",
                 "model_request.py", "portfolio_arithmetic.py", "eligible_balances.py",
                 "balance_range.py", "model_chat.py", "governed_outbox.py", "governed_outbox.rego",
                 "governed_outbox.wasm"):
        shutil.copyfile(ROOT / examples / name, dest / name)
    for name in git("ls-files", "--", (examples / "polars_guide").as_posix()).splitlines():
        target = dest / Path(name).relative_to(examples)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)


def stage(build, dest):
    validate(build)
    dest.mkdir(parents=True)
    for part in ("deps", "wheels"):
        (dest / part).mkdir()
        for wheel in (build / part).glob("*.whl"):
            shutil.copyfile(wheel, dest / part / wheel.name)
    for name in ("VERSION", "requirements-win-x64.txt", "scripts/install.ps1", "scripts/check.py",
                 "README.md", "AGENTS.md", "llms.txt", "INTEGRATIONS.md",
                 "tn-proto/LICENSE", "vendor/llama.cpp.LICENSE"):
        shutil.copyfile(ROOT / name, dest / Path(name).name)
    stage_examples(dest / "example")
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
    refs = git("for-each-ref", "--points-at=HEAD", "--format=%(refname)", "refs/heads/main").splitlines()
    git("bundle", "create", str(dest / "tn.bundle"), "HEAD", *refs, "refs/tags/" + TAG)
    git("bundle", "verify", str(dest / "tn.bundle"))
    (dest / "COMMIT").write_bytes((git("rev-parse", "HEAD") + "\n").encode())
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
    package(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "build")
