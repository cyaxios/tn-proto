"""Accept distribution artifacts only from successful release builds on main."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from zipfile import ZipFile

from wheel_release import PACKAGES, VERSION, source_commit, verify_sdist_contents, verify_wheel

TARGETS = {
    "linux-x86_64": "manylinux_2_28_x86_64",
    "linux-arm64": "manylinux_2_28_aarch64",
    "macos-arm64": "macosx_13_0_arm64",
    "macos-x86_64": "macosx_13_0_x86_64",
    "windows-x64": "win_amd64",
}


def api(route):
    repo = os.environ["GITHUB_REPOSITORY"]
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{route}"]))


def check_run(run_id, workflow):
    if not re.fullmatch("[0-9]+", run_id):
        raise ValueError("Expected a numeric workflow run ID")
    run = api(f"actions/runs/{run_id}")
    expected = {
        "event": "workflow_dispatch", "head_branch": "main", "conclusion": "success",
        "path": f".github/workflows/{workflow}.yml",
    }
    if any(run.get(k) != v for k, v in expected.items()):
        raise ValueError(f"Expected a successful main run of {workflow}")
    if run["head_repository"]["full_name"] != os.environ["GITHUB_REPOSITORY"]:
        raise ValueError("Release artifacts must originate in this repository")
    version = api(f"contents/VERSION?ref={run['head_sha']}")
    if version["sha"] != api("contents/VERSION?ref=" + os.environ["GITHUB_SHA"])["sha"]:
        raise ValueError("The build used another release version")
    print(workflow, run_id, run["head_sha"])


def contents(path):
    with ZipFile(path) as archive:
        return {name: hashlib.sha256(archive.read(name)).digest() for name in archive.namelist()}


def platform_files(source, platform):
    wheel_dir = source / f"wheels-{platform}"
    if (wheel_dir / "COMMIT").read_text().strip() != source_commit():
        raise ValueError(f"Wheel source differs from the tag on {platform}")
    wheels = sorted(wheel_dir.glob("*.whl"))
    if len(wheels) != len(PACKAGES) or set(map(verify_wheel, wheels)) != set(PACKAGES):
        raise ValueError(f"Incomplete wheel set for {platform}")
    native, = wheel_dir.glob(f"tn_proto-{VERSION}-*-abi3-*.whl")
    if native.name != f"tn_proto-{VERSION}-cp39-abi3-{TARGETS[platform]}.whl":
        raise ValueError(f"Unexpected native platform {native.name}")
    pure = [w for w in wheels if w != native]
    if not all(w.name.endswith("-py3-none-any.whl") for w in pure):
        raise ValueError(f"Unexpected binary adapter in {platform}")
    return native, pure


def collect(directory, target):
    source = Path("artifacts")
    directory.mkdir(exist_ok=False)
    canonical = {}
    for platform_name in TARGETS:
        native, adapters = platform_files(source, platform_name)
        if target != "adapters":
            shutil.copyfile(native, directory / native.name)
        current = {w.name: contents(w) for w in adapters}
        if not canonical:
            canonical = current
            if target != "protocol":
                for wheel in adapters:
                    shutil.copyfile(wheel, directory / wheel.name)
        elif canonical != current:
            raise ValueError(f"Adapter wheel contents differ for {platform_name}")
    if target != "adapters":
        archive = source / "wheels-linux-x86_64" / f"tn_proto-{VERSION}.tar.gz"
        verify_sdist_contents(archive)
        shutil.copyfile(archive, directory / archive.name)
    for file in sorted(directory.iterdir()):
        print(hashlib.sha256(file.read_bytes()).hexdigest(), file.name)


if __name__ == "__main__":
    if sys.argv[1:] == ["check"]:
        check_run(os.environ["WHEEL_RUN"], "release-python")
        if "SERVER_RUN" in os.environ:
            check_run(os.environ["SERVER_RUN"], "release-servers")
    elif sys.argv[1:] == ["collect"] and os.environ["TARGET"] in ("check", "protocol", "adapters"):
        collect(Path("upload"), os.environ["TARGET"])
    else:
        raise SystemExit("Use check or collect")
