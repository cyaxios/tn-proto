"""Package and verify an offline release on the native Unix target."""

from argparse import ArgumentParser
from email.parser import BytesParser
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import zipfile

from check_unix import PLATFORMS, check_platform, runtime
from wheels import check_python_requirement

SCRIPTS = Path(__file__).resolve().parent
LOCK = SCRIPTS / "requirements-unix.txt"


def command(*argv, **options):
    return subprocess.check_output(argv, encoding="utf8", **options).strip()


def release_source(source):
    """Use the wheel, policy and example checks shipped with the selected source."""
    sys.path.insert(0, str(source / "scripts"))
    import package as release

    if release.ROOT != source:
        raise ValueError("Incorrect source checkout")
    commit = release.git("rev-parse", "HEAD")
    if release.git("rev-parse", f"{release.TAG}^{{commit}}") != commit:
        raise ValueError("The source must be checked out at its release tag")
    if release.git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("The tagged source has changes")
    return release, commit


def dependencies(directory, target):
    directory.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PIP_CONFIG_FILE=os.devnull)
    args = [sys.executable, "-I", "-m", "pip", "--isolated", "wheel", "--no-deps",
            "--disable-pip-version-check", "--no-cache-dir", "--only-binary=:all:",
            "--wheel-dir", directory, "--require-hashes", "-r", LOCK]
    if target == "macos-x86_64":
        if any(directory.glob("cryptography-*.whl")):
            raise ValueError("Use an empty Intel wheel directory for the pinned source build")
        env.update(OPENSSL_STATIC="1", OPENSSL_DIR=command("brew", "--prefix", "openssl@3"))
        args += ["--no-binary", "cryptography"]
    subprocess.run(args, env=env, check=True)


def check_static_openssl(wheel):
    """The Intel wheel must run on a Mac without the builder's Homebrew libraries."""
    with TemporaryDirectory() as temp, zipfile.ZipFile(wheel) as archive:
        native, = (n for n in archive.namelist() if n.endswith(".so") and "_rust" in n)
        path = archive.extract(native, temp)
        own_id = command("otool", "-D", path).splitlines()[1:]
        links = command("otool", "-L", path).splitlines()[1:]
        for index, line in enumerate(links):
            name = line.strip().split(" (compatibility version", 1)[0]
            if (index == 0 and len(own_id) == 1 and own_id[0].strip() == name
                    and name == "@rpath/" + native.replace("/", ".")):
                continue
            if not name.startswith(("/usr/lib/", "/System/Library/")):
                raise ValueError(f"Unexpected shared dependency in {wheel.name} {line}")


def dependency_pins(release, directory, target):
    pins = {}
    for line in LOCK.read_text().splitlines():
        name, *hashes = line.split(" --hash=sha256:")
        pins[name] = hashes
    for path in sorted(directory.glob("*.whl")):
        name, version, *_ = path.name.split("-")
        pin = name.lower().replace("_", "-") + "==" + version
        digest = release.digest(path)
        if pin not in pins:
            raise ValueError(f"Unexpected wheel {path.name}")
        hashes = pins.pop(pin)
        if target == "macos-x86_64" and name == "cryptography":
            check_static_openssl(path)
        elif digest not in hashes:
            raise ValueError(f"Dependency checksum mismatch for {path.name}")
        yield path, pin, digest
    if pins:
        raise ValueError(f"Missing dependencies {sorted(pins)}")


def tn_pins(release, directory):
    expected = dict(release.PACKAGES)
    for path in sorted(directory.glob("*.whl")):
        name = release.verify_wheel(path)
        with zipfile.ZipFile(path) as archive:
            info, = (n for n in archive.namelist() if n.endswith(".dist-info/METADATA"))
            check_python_requirement(BytesParser().parsebytes(archive.read(info)))
        if name not in expected:
            raise ValueError(f"Unexpected TN wheel {path.name}")
        pin = f"{name}{expected.pop(name)}=={release.VERSION}"
        yield path, pin, release.digest(path)
    if expected:
        raise ValueError(f"Missing TN packages {sorted(expected)}")


def stage_packages(release, build, dest, target):
    dependencies(build / "deps", target)
    pins = []
    for folder, wheels in (
        ("deps", dependency_pins(release, build / "deps", target)),
        ("wheels", tn_pins(release, build / "wheels")),
    ):
        (dest / folder).mkdir()
        for path, pin, digest in wheels:
            shutil.copyfile(path, dest / folder / path.name)
            pins.append(f"{pin} --hash=sha256:{digest}\n")
    (dest / "requirements.txt").write_text("".join(pins))


def stage_server(release, build, dest, commit):
    incoming = build / "bin"
    server = dest / "bin/tn-llama"
    server.parent.mkdir()
    shutil.copyfile(incoming / server.name, server)
    marker, hashes = incoming / "COMMIT", incoming / "SHA256SUMS"
    if marker.read_text().strip() != commit:
        raise ValueError("TN-Llama and the release tag use different commits")
    if hashes.read_text().split() != [release.digest(server), server.name]:
        raise ValueError("TN-Llama artifact checksum mismatch")
    server.chmod(0o755)
    release.check_server(server, release.VERSION)
    policy = release.ROOT / "tn-llama/crates/tn-runtime/src/report_policy.wasm"
    if policy.read_bytes() not in server.read_bytes():
        raise ValueError("TN-Llama lacks the release report policy.")


def stage_files(release, dest, target, commit):
    release.stage_guides(dest)
    walkthrough = "tn-duckdb/walkthrough.html"
    shutil.copyfile(release.ROOT / walkthrough, dest / walkthrough)
    for name in ("VERSION", "scripts/check.py", "AGENTS.md", "INTEGRATIONS.md"):
        shutil.copyfile(release.ROOT / name, dest / Path(name).name)
    shutil.copyfile(SCRIPTS.parent / "llms.txt", dest / "llms.txt")
    for name in ("install.sh", "check_unix.py"):
        shutil.copyfile(SCRIPTS / name, dest / name)
    (dest / "install.sh").chmod(0o755)
    shutil.copyfile(SCRIPTS.parent / "README.md", dest / "README.md")
    guides = command("git", "-C", SCRIPTS.parent, "ls-files", "--",
                     "docs", "tn-*/README.md", "examples/*.py", "examples/*.md").splitlines()
    for file in guides:
        path = dest / file
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SCRIPTS.parent / file, path)
    (dest / "COMMIT").write_text(commit + "\n")
    packaging = command("git", "-C", SCRIPTS.parent, "rev-parse", "HEAD")
    (dest / "PACKAGING_COMMIT").write_text(packaging + "\n")
    (dest / "PLATFORM").write_text(target + "\n")
    (dest / "PYTHON").write_text(runtime() + "\n")
    source = dest / "tn-src.zip"
    release.git("archive", "--format=zip", "--prefix=tn-src/", "--output", str(source), commit)
    with zipfile.ZipFile(source) as archive:
        if archive.comment.decode() != commit or archive.testzip():
            raise ValueError("Source archive verification failed")


def smoke_test(archive, name):
    with TemporaryDirectory() as temp:
        with tarfile.open(archive, "r:gz") as packed:
            packed.extractall(temp, filter="data")
        root = Path(temp) / name
        env = dict(os.environ, PYTHON=sys.executable, PIP_NO_INDEX="1")
        subprocess.run([root / "install.sh"], cwd=root, env=env, check=True)


def package(source, build, output, target):
    check_platform(target)
    release, commit = release_source(source)
    if (build / "wheels/COMMIT").read_text().strip() != commit:
        raise ValueError("Wheel source differs from the tag")
    suffix = runtime().replace(".", "")
    name = f"TN-{release.VERSION}-{target}-cp{suffix}"
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{name}.tar.gz"
    if archive.exists() or archive.with_suffix(".gz.sha256").exists():
        raise FileExistsError(f"Release output already exists for {name}")
    with TemporaryDirectory(dir=output) as temp:
        dest = Path(temp) / name
        dest.mkdir()
        stage_server(release, build, dest, commit)
        stage_packages(release, build, dest, target)
        stage_files(release, dest, target, commit)
        release.checksums(dest)
        candidate = Path(temp) / archive.name
        with tarfile.open(candidate, "x:gz", compresslevel=4) as packed:
            packed.add(dest, arcname=name)
        smoke_test(candidate, name)
        candidate.rename(archive)
    checksum = f"{release.digest(archive)}  {archive.name}\n"
    archive.with_suffix(".gz.sha256").write_text(checksum)
    print(checksum.strip())


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--dest", required=True, type=Path)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    args = parser.parse_args()
    package(args.source.resolve(), args.out.resolve(), args.dest.resolve(), args.platform)


if __name__ == "__main__":
    main()
