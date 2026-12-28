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

from wheels import portable_wheel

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


def verify_wheel(wheel):
    with ZipFile(wheel) as z:
        entry, = [name for name in z.namelist() if name.endswith(".dist-info/METADATA")]
        meta = BytesParser().parsebytes(z.read(entry))
        package = meta["Name"]
        if meta["Version"] != VERSION or not meta.get_payload() or not meta["Project-URL"]:
            raise ValueError(f"Missing or inconsistent metadata for {package}")
        if package != "tn-proto":
            deps = [d.replace(" ", "") for d in meta.get_all("Requires-Dist", [])]
            if f"tn-proto=={VERSION}" not in deps:
                raise ValueError(f"Missing release pin on {package}")
        source = SOURCE / PACKAGES[package]
        if package == "tn-llama-client":
            source = source / "python"
        mod = "tn" if package == "tn-proto" else package.replace("-", "_")
        for path in (source / mod).rglob("*"):
            if path.is_file() and path.suffix in (".py", ".pyi", ".rego", ".wasm", ".typed"):
                if z.read(path.relative_to(source).as_posix()) != path.read_bytes():
                    raise ValueError(f"Tagged source differs from wheel for {path}")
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


def verify_sdist():
    package, = DIST.glob("tn_proto-*.tar.gz")
    with tarfile.open(package) as archive:
        license_path = f"tn_proto-{VERSION}/LICENSE"
        with archive.extractfile(license_path) as license_file:
            if license_file.read() != (SOURCE / "tn-proto/LICENSE").read_bytes():
                raise ValueError("The source distribution lacks the tagged license")
        for name in archive.getnames():
            if any(part in Path(name).parts for part in (".git", "target", ".tn", "__pycache__")):
                raise ValueError(f"Unwanted source path {name}")
    run(sys.executable, "-m", "twine", "check", "--strict", package)
    run(sys.executable, "-m", "pip", "install", "--no-deps", "--force-reinstall", package)
    smoke()


if __name__ == "__main__":
    actions = {fn.__name__: fn for fn in (release, prepare, adapters, validate, smoke, verify_sdist)}
    for step in sys.argv[1:]:
        actions[step]()
