"""Offline checks for the artifacts passed from the build jobs to the release jobs."""

from base64 import urlsafe_b64encode
from contextlib import chdir, redirect_stdout
import hashlib
from io import BytesIO, StringIO
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import release_inputs as inputs
import wheel_release as wheels


VERSION = wheels.VERSION
TAGGED = "a" * 40
OTHER = "b" * 40
REPO = "cyaxios/tn-proto"
LINUX = "linux-x86_64"
MAC = "macos-arm64"
ADAPTERS = {"tn-catalog", "tn-duckdb", "tn-llama-client", "tn-polars", "tn-postgres"}
PLATFORMS = {
    LINUX: "manylinux_2_28_x86_64", "linux-arm64": "manylinux_2_28_aarch64",
    MAC: "macosx_13_0_arm64", "macos-x86_64": "macosx_13_0_x86_64",
    "windows-x64": "win_amd64",
}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY=REPO, GITHUB_SHA=OTHER))
        self.enterContext(redirect_stdout(StringIO()))
        self.run_info = {
            "event": "workflow_dispatch", "head_branch": "main", "conclusion": "success",
            "path": ".github/workflows/release-python.yml", "head_sha": TAGGED,
            "head_repository": {"full_name": REPO},
        }
        self.api = self.enterContext(patch.object(inputs, "api"))

    def test_same_version_allows_separate_build_and_publication_commits(self):
        self.api.side_effect = [self.run_info, {"sha": "same"}, {"sha": "same"}]
        inputs.check_run("42", "release-python")
        routes = [entry.args[0] for entry in self.api.call_args_list]
        self.assertEqual(routes, ["actions/runs/42", f"contents/VERSION?ref={TAGGED}",
                                  f"contents/VERSION?ref={OTHER}"])

    def test_foreign_or_unsuccessful_build_is_rejected_before_reading_files(self):
        for key, value in (
            ("event", "pull_request"), ("head_branch", "preview"), ("conclusion", "failure"),
            ("path", ".github/workflows/other.yml"), ("head_repository", {"full_name": "fork/tn"}),
        ):
            with self.subTest(key=key):
                self.api.reset_mock()
                self.api.return_value = {**self.run_info, key: value}
                with self.assertRaises(ValueError):
                    inputs.check_run("42", "release-python")
                self.api.assert_called_once_with("actions/runs/42")

    def test_version_file_mismatch(self):
        self.api.side_effect = [self.run_info, {"sha": "one"}, {"sha": "two"}]
        with self.assertRaises(ValueError):
            inputs.check_run("42", "release-python")

    def test_invalid_id_never_reaches_the_api(self):
        with self.assertRaises(ValueError):
            inputs.check_run("42/other", "release-python")
        self.api.assert_not_called()


class ManifestTests(unittest.TestCase):
    manifest = f"""
[build-system]
build-backend = "maturin"

[project]
name = "tn-proto"
version = "{VERSION}"
requires-python = ">=3.12"
dependencies = ["PyYAML>=6"]
"""

    def test_project_documentation_updates(self):
        extra = """
description = "TN objects"
license = "Apache-2.0"
readme = "README.md"
[project.urls]
Repository = "https://github.com/cyaxios/tn-proto"
"""
        wheels.compare_manifests(self.manifest, self.manifest + extra)

    def test_package_identity_build_and_dependencies_are_preserved(self):
        for field in ("maturin", "tn-proto", VERSION, ">=3.12", "PyYAML>=6"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                wheels.compare_manifests(self.manifest, self.manifest.replace(field, "other"))
        stale = self.manifest.replace(VERSION, "1.0.0")
        with self.assertRaises(ValueError):
            wheels.compare_manifests(stale, stale)

    def test_wrong_checkout_cannot_produce_the_commit_marker(self):
        with patch.object(wheels.subprocess, "check_output", side_effect=[TAGGED, OTHER]):
            with self.assertRaises(ValueError):
                wheels.source_commit()


class ReleaseFiles(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(chdir(root))
        self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(patch.object(wheels, "SOURCE", root / "source"))
        self.enterContext(patch.object(inputs, "source_commit", return_value=TAGGED))
        self.assertEqual(inputs.TARGETS, PLATFORMS)
        self.source_files = {
            "LICENSE": b"Apache-2.0\n",
            "Cargo.lock": b"version = 4\n",
            "Cargo.toml": b"[workspace]\n",
            "crypto/tn-py/Cargo.toml": b'[package]\nname = "tn-py"\n',
            "crypto/tn-py/src/lib.rs": b"fn main() {}\n",
        }
        for name, data in self.source_files.items():
            path = wheels.SOURCE / "tn-proto" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.artifacts = root / "artifacts"
        for platform in PLATFORMS:
            directory = self.directory(platform)
            directory.mkdir(parents=True)
            (directory / "COMMIT").write_text(TAGGED + "\n")
            for name in wheels.PACKAGES:
                self.write_wheel(name, platform)
        self.sdist = self.directory(LINUX) / f"tn_proto-{VERSION}.tar.gz"
        self.write_sdist()

    def write_sdist(self, *, omit=None, changes=None):
        files = {
            "PKG-INFO": f"Name: tn-proto\nVersion: {VERSION}\n".encode(),
            "pyproject.toml": ManifestTests.manifest.encode(),
            "tn/__init__.py": b"module\n",
            **self.source_files,
        }
        files.update(changes or {})
        files.pop(omit, None)
        with tarfile.open(self.sdist, "w:gz") as archive:
            for name, data in files.items():
                member = tarfile.TarInfo(f"tn_proto-{VERSION}/{name}")
                member.size = len(data)
                archive.addfile(member, BytesIO(data))

    def directory(self, platform):
        return self.artifacts / f"wheels-{platform}"

    @staticmethod
    def write_record(archive, info):
        rows = []
        for item in archive.infolist():
            digest = hashlib.sha256(archive.read(item)).digest()
            encoded = urlsafe_b64encode(digest).decode().rstrip("=")
            rows.append(f"{item.filename},sha256={encoded},{item.file_size}")
        rows.append(f"{info}RECORD,,")
        archive.writestr(info + "RECORD", "\n".join(rows) + "\n")

    def write_wheel(self, name, platform=LINUX, *, version=VERSION, pin=VERSION,
                    project_url=wheels.REPO, description="TN", payload=b"module\n",
                    tag=None, extra=None, binary=b"native", license_text=b"Apache-2.0\n",
                    record=True, policy=b"wasm", requires_python=">=3.12"):
        dist = name.replace("-", "_")
        native = name == "tn-proto"
        tag = tag or (f"cp39-abi3-{PLATFORMS[platform]}" if native else "py3-none-any")
        path = self.directory(platform) / f"{dist}-{VERSION}-{tag}.whl"
        source = wheels.SOURCE / wheels.PACKAGES[name]
        if name == "tn-llama-client":
            source = source / "python"
        module = Path("tn" if native else dist) / "__init__.py"
        (source / module).parent.mkdir(parents=True, exist_ok=True)
        (source / module).write_bytes(b"module\n")
        fields = [f"Name: {name}", f"Version: {version}"]
        if requires_python:
            fields.append(f"Requires-Python: {requires_python}")
        if project_url:
            fields.append(f"Project-URL: Repository, {project_url}")
        if not native and pin:
            fields.append(f"Requires-Dist: tn-proto=={pin}")
        metadata = "\n".join(fields) + "\n\n" + description
        with ZipFile(path, "w") as archive:
            info = f"{dist}-{VERSION}.dist-info/"
            archive.writestr(info + "METADATA", metadata)
            archive.writestr(info + "WHEEL", f"Wheel-Version: 1.0\nTag: {tag}\n")
            archive.writestr(module.as_posix(), payload)
            if native:
                extension = "pyd" if tag.endswith("win_amd64") else "abi3.so"
                archive.writestr(f"tn/_native.{extension}", binary)
                archive.writestr(info + "licenses/LICENSE", license_text)
            if name == "tn-catalog":
                (source / "tn_catalog/access.wasm").write_bytes(b"wasm")
                archive.writestr("tn_catalog/access.wasm", policy)
            if extra:
                archive.writestr(extra, b"foreign")
            if record:
                self.write_record(archive, info)
        return path

    def test_required_runtime_matches_the_supported_minimum(self):
        for name in ("tn-proto", "tn-catalog"):
            for requirement in (None, ">=3.11", ">=3.13"):
                with self.subTest(name=name, requirement=requirement):
                    path = self.write_wheel(name, requires_python=requirement)
                    with self.assertRaisesRegex(ValueError, "Requires-Python"):
                        wheels.verify_wheel(path)

    def test_wrong_source_marker(self):
        (self.directory(LINUX) / "COMMIT").write_text(OTHER)
        with self.assertRaises(ValueError):
            inputs.platform_files(self.artifacts, LINUX)

    def test_wrong_native_target(self):
        native = self.write_wheel("tn-proto")
        native.unlink()
        for platform in (PLATFORMS[MAC], PLATFORMS[LINUX] + ".win_amd64"):
            with self.subTest(platform=platform):
                wrong = self.write_wheel("tn-proto", tag=f"cp39-abi3-{platform}")
                with self.assertRaises(ValueError):
                    inputs.platform_files(self.artifacts, LINUX)
                wrong.unlink()

    def test_exact_adapter_tag(self):
        self.write_wheel("tn-catalog").unlink()
        for tag in ("py3-none-win_amd64", "1-py3-none-any"):
            with self.subTest(tag=tag):
                wrong = self.write_wheel("tn-catalog", tag=tag)
                with self.assertRaises(ValueError):
                    inputs.platform_files(self.artifacts, LINUX)
                wrong.unlink()

    def test_record_required(self):
        with self.assertRaises(ValueError):
            wheels.verify_wheel(self.write_wheel("tn-catalog", record=False))

    def test_filename_must_agree_with_distribution_and_tag(self):
        path = self.write_wheel("tn-catalog")
        for old, new in (("tn_catalog", "foreign"), ("py3", "py2")):
            with self.subTest(new=new):
                renamed = path.rename(path.with_name(path.name.replace(old, new)))
                with self.assertRaises(ValueError):
                    wheels.verify_wheel(renamed)
                renamed.rename(path)

    def test_empty_binary_or_foreign_license(self):
        for fields in ({"binary": b""}, {"license_text": b"foreign"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                wheels.verify_wheel(self.write_wheel("tn-proto", **fields))

    def test_extra_wheel_code(self):
        for extra in ("tn_catalog/foreign.py", "other/__init__.py", "foreign.pth"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                wheels.verify_wheel(self.write_wheel("tn-catalog", extra=extra))

    def test_missing_or_extra_wheels(self):
        extra = self.directory(LINUX) / "foreign-1-py3-none-any.whl"
        extra.write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            inputs.platform_files(self.artifacts, LINUX)
        extra.unlink()
        self.write_wheel("tn-postgres").unlink()
        with self.assertRaises(ValueError):
            inputs.platform_files(self.artifacts, LINUX)

    def test_catalog_policy_matches_tag(self):
        with self.assertRaises(ValueError):
            wheels.verify_wheel(self.write_wheel("tn-catalog", policy=b"other"))

    def test_metadata_source_and_exact_pin(self):
        for changes in ({"version": "1.0"}, {"pin": None}, {"pin": "1.0"},
                        {"project_url": None}, {"description": ""}, {"payload": b"changed"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                wheels.verify_wheel(self.write_wheel("tn-catalog", **changes))

    def test_adapter_mismatch_between_platforms(self):
        self.write_wheel("tn-duckdb", MAC, description="Different package description")
        with self.assertRaises(ValueError):
            inputs.collect(Path("upload"), "adapters")

    def test_sdist_identity_and_contents(self):
        for name, data in (
            ("PKG-INFO", f"Name: foreign\nVersion: {VERSION}\n".encode()),
            ("PKG-INFO", b"Name: tn-proto\nVersion: 1.0\n"),
            ("tn/__init__.py", b"other"), ("crypto/tn-py/src/lib.rs", b"other"),
            ("Cargo.lock", b"other"), ("crypto/tn-py/Cargo.toml", b"other"),
            ("LICENSE", b"other"), ("target/Cargo.toml", b""), ("../Cargo.toml", b""),
            ("foreign.exe", b""),
        ):
            with self.subTest(name=name, data=data):
                self.write_sdist(changes={name: data})
                with self.assertRaises(ValueError):
                    wheels.verify_sdist_contents(self.sdist)

    def test_protocol_collection_requires_complete_sdist(self):
        self.write_sdist(omit="crypto/tn-py/src/lib.rs")
        with self.assertRaises(ValueError):
            inputs.collect(Path("upload"), "protocol")

    def test_publication_sets(self):
        native = {f"tn_proto-{VERSION}-cp39-abi3-{tag}.whl" for tag in PLATFORMS.values()}
        adapters = {f"{name.replace('-', '_')}-{VERSION}-py3-none-any.whl" for name in ADAPTERS}
        protocol = native | {self.sdist.name}
        for target, expected in (("protocol", protocol), ("adapters", adapters),
                                 ("check", protocol | adapters)):
            with self.subTest(target=target):
                inputs.collect(Path(target), target)
                self.assertEqual({p.name for p in Path(target).iterdir()}, expected)


if __name__ == "__main__":
    unittest.main()
