"""Prepare metadata on a release snapshot and check wheel contents before publishing."""

from email.parser import BytesParser
from importlib import metadata
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from urllib.parse import urljoin
from zipfile import ZipFile

from wheels import check_python_requirement, portable_wheel

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "source"
DIST = ROOT / "wheelhouse"
PACKAGES = {
    "tn-proto": "tn-proto/python",
    "tn-llama-client": "tn-llama",
    "tn-catalog": "tn-catalog",
    "tn-duckdb": "tn-duckdb",
    "tn-polars": "tn-polars",
    "tn-postgres": "tn-postgres",
}
VERSION = (ROOT / "VERSION").read_text().strip()
TAG = "v" + VERSION
REPO = "https://github.com/cyaxios/tn-proto"


def run(*args, cwd=ROOT):
    subprocess.run(args, check=True, cwd=cwd)


def release():
    if not re.fullmatch(r"20\d{2}\.\d{1,2}\.\d{1,2}", VERSION):
        raise ValueError("Invalid release version")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
        print(f"tag={TAG}", file=out)


def compare_manifests(original, updated):
    before = tomllib.loads(original)
    after = tomllib.loads(updated)
    for config in before, after:
        for key in ("description", "urls", "readme", "license"):
            config["project"].pop(key, None)
    if before != after or before["project"]["version"] != VERSION:
        raise ValueError("Wheel manifests must preserve the tagged build and dependencies")


def source_commit():
    def ref(name):
        return subprocess.check_output(
            ["git", "-C", SOURCE, "rev-parse", name], text=True,
        ).strip()

    commit = ref("HEAD")
    if commit != ref(TAG + "^{commit}"):
        raise ValueError("Unexpected release source commit")
    return commit


def prepare():
    if (SOURCE / "VERSION").read_text().strip() != VERSION:
        raise ValueError("Release tag and package versions differ")
    for path in PACKAGES.values():
        directory = SOURCE / path
        config = directory / "pyproject.toml"
        updated = (ROOT / path / "pyproject.toml").read_text(encoding="utf8")
        compare_manifests(config.read_text(encoding="utf8"), updated)
        if config.parent == SOURCE / "tn-proto/python":
            field = 'license = "Apache-2.0"'
            updated = updated.replace(field, field + '\nlicense-files = ["LICENSE"]')
        config.write_text(updated, encoding="utf8", newline="\n")
        url = f"{REPO}/blob/main/{path}/"
        readme = (ROOT / path / "README.md").read_text(encoding="utf8")
        readme = re.sub(r"\]\((?!#)([^) ]+)\)", lambda m: "](" + urljoin(url, m[1]) + ")", readme)
        (directory / "README.md").write_text(readme, encoding="utf8", newline="\n")
    shutil.copyfile(SOURCE / "tn-proto/LICENSE", SOURCE / "tn-proto/python/LICENSE")
    DIST.mkdir(exist_ok=True)
    (DIST / "COMMIT").write_text(source_commit() + "\n")


def adapters():
    for name, project in PACKAGES.items():
        if name != "tn-proto":
            run(sys.executable, "-m", "hatchling", "build", "-t", "wheel", "-d", DIST,
                cwd=SOURCE / project)


def check_modules(archive, package, info, tag):
    module = "tn" if package == "tn-proto" else package.replace("-", "_")
    source = SOURCE / PACKAGES[package]
    if package == "tn-llama-client":
        source = source / "python"
    allowed = {info + name for name in ("METADATA", "WHEEL", "RECORD")}
    if package == "tn-proto":
        binary = "tn/_native.pyd" if tag.endswith("win_amd64") else "tn/_native.abi3.so"
        if not archive.getinfo(binary).file_size:
            raise ValueError("Missing native extension")
        license_name = info + "licenses/LICENSE"
        if archive.read(license_name) != (SOURCE / "tn-proto/LICENSE").read_bytes():
            raise ValueError("License differs from the protocol source")
        allowed.update((binary, license_name, info + "sboms/tn-proto-native.cyclonedx.json"))
    for path in (source / module).rglob("*"):
        if path.is_file() and path.suffix in (".py", ".pyi", ".rego", ".wasm", ".typed"):
            name = path.relative_to(source).as_posix()
            if archive.read(name) != path.read_bytes():
                raise ValueError(f"Tagged source differs from wheel for {name}")
            allowed.add(name)
    names = archive.namelist()
    if info + "RECORD" not in names or len(set(names)) != len(names) or set(names) - allowed:
        raise ValueError(f"Unexpected wheel content for {package}")


def verify_wheel(wheel):
    with ZipFile(wheel) as z:
        entry, = [name for name in z.namelist() if name.endswith(".dist-info/METADATA")]
        meta = BytesParser().parsebytes(z.read(entry))
        check_python_requirement(meta)
        package = meta["Name"]
        if package not in PACKAGES or meta["Version"] != VERSION or not meta.get_payload():
            raise ValueError(f"Missing or inconsistent metadata for {package}")
        stem = f"{package.replace('-', '_')}-{VERSION}"
        info = stem + ".dist-info/"
        if entry != info + "METADATA" or not meta["Project-URL"]:
            raise ValueError(f"Unexpected distribution identity for {package}")
        tag, = BytesParser().parsebytes(z.read(info + "WHEEL")).get_all("Tag", [])
        if wheel.name != f"{stem}-{tag}.whl":
            raise ValueError(f"Filename and wheel metadata differ for {package}")
        if package != "tn-proto":
            deps = [d.replace(" ", "") for d in meta.get_all("Requires-Dist", [])]
            if tag != "py3-none-any" or f"tn-proto=={VERSION}" not in deps:
                raise ValueError(f"Unexpected adapter tag or release pin on {package}")
        check_modules(z, package, info, tag)
        print(package, wheel.name)
        return package


def validate():
    native, = DIST.glob("tn_proto-*.whl")
    portable_wheel(native, Path("/io/source") if sys.platform.startswith("linux") else SOURCE)
    if sys.platform.startswith("linux") and "manylinux" not in native.name:
        raise ValueError(f"Nonportable wheel {native}")
    wheels = sorted(DIST.glob("*.whl"))
    if len(wheels) != len(PACKAGES) or set(map(verify_wheel, wheels)) != set(PACKAGES):
        raise ValueError("Incomplete TN release")
    run(sys.executable, "-m", "twine", "check", "--strict", *wheels)


def smoke():
    import tn

    if tn.__version__ != VERSION or not Path(tn.__file__).resolve().is_relative_to(sys.prefix):
        raise ValueError("Test must load the installed TN wheel")
    for name in PACKAGES:
        if metadata.version(name) != VERSION:
            raise ValueError(f"Unexpected {name} version")
    examples = SOURCE / "tn-proto/python/examples"
    readme = (SOURCE / "tn-proto/python/README.md").read_text(encoding="utf8")
    snippet, = re.findall(r"```python\n(.*?)\n```", readme, re.S)
    run(sys.executable, "-I", "-c", snippet)
    for layout, cache in [("inline", "off"), ("split", "on")]:
        os.environ.update(TN_GOVERNANCE_LAYOUT=layout, TN_GOVERNANCE_CACHE=cache)
        for example in ("portfolio_arithmetic", "eligible_balances", "governed_outbox", "model_request"):
            run(sys.executable, "-B", "-s", examples / f"{example}.py")


def verify_sdist_contents(package):
    prefix = f"tn_proto-{VERSION}/"
    required = {"PKG-INFO", "Cargo.toml", "Cargo.lock", "pyproject.toml",
                "crypto/tn-py/src/lib.rs", "tn/__init__.py", "LICENSE"}
    seen = set()
    with tarfile.open(package) as archive:
        for member in archive:
            name = member.name.removeprefix(prefix)
            if not member.isfile() or name == member.name or name in seen:
                raise ValueError(f"Unexpected source archive entry {member.name}")
            parts = Path(name).parts
            if (Path(name).is_absolute() or "\\" in name or
                    set(parts) & {"..", ".git", "target", ".tn", "__pycache__"}):
                raise ValueError(f"Unwanted source path {name}")
            seen.add(name)
            if name == "PKG-INFO":
                meta = BytesParser().parsebytes(archive.extractfile(member).read())
                if meta["Name"] != "tn-proto" or meta["Version"] != VERSION:
                    raise ValueError("Source archive metadata mismatch")
            elif name in ("LICENSE", "Cargo.lock") or name.endswith(
                (".rs", ".py", ".pyi", ".typed", ".json", "/Cargo.toml")
            ):
                root = SOURCE / "tn-proto"
                path = root / "python" / name if name.startswith("tn/") else root / name
                if archive.extractfile(member).read() != path.read_bytes():
                    raise ValueError(f"Source distribution differs from tag for {name}")
            elif name not in required | {"README.md"}:
                raise ValueError(f"Unexpected source archive member {name}")
    if required - seen:
        raise ValueError(f"Incomplete source distribution: {sorted(required - seen)}")


def verify_sdist():
    package, = DIST.glob("tn_proto-*.tar.gz")
    verify_sdist_contents(package)
    run(sys.executable, "-m", "twine", "check", "--strict", package)
    run(sys.executable, "-m", "pip", "install", "--no-deps", "--force-reinstall", package)
    smoke()


if __name__ == "__main__":
    actions = {fn.__name__: fn for fn in (release, prepare, adapters, validate, smoke, verify_sdist)}
    for step in sys.argv[1:]:
        actions[step]()
