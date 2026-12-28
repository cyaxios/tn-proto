"""Exercise the Unix archive and installer checks without downloading packages."""

import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import check_unix
import package_unix


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class InstallationFiles(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.files = ("check.py", "check_unix.py", "install.sh", "PLATFORM", "VERSION",
                      "requirements.txt", "bin/tn-llama", "deps/pkg.whl", "wheels/tn.whl")
        lines = []
        for name in self.files:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(name)
            lines.append(f"{digest(path)}  {name}\n")
        self.manifest = self.root / "SHA256SUMS"
        self.manifest.write_text("".join(lines))

    def test_intact_archive(self):
        check_unix.verify_files(self.root)

    def test_changed_binary(self):
        (self.root / "bin/tn-llama").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            check_unix.verify_files(self.root)

    def test_unlisted_dependency(self):
        (self.root / "deps/extra.whl").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "Unexpected wheel"):
            check_unix.verify_files(self.root)

    def test_missing_installer_hash(self):
        self.manifest.write_text("".join(self.manifest.read_text().splitlines(True)[1:]))
        with self.assertRaisesRegex(ValueError, "Incomplete release"):
            check_unix.verify_files(self.root)

    def test_existing_destination_untouched(self):
        with self.assertRaisesRegex(SystemExit, "unused directory"):
            check_unix.install(self.root)
        check_unix.verify_files(self.root)


class NativePackage(unittest.TestCase):
    def test_reject_cross_architecture(self):
        with patch.object(check_unix.platform, "machine", return_value="x86_64"):
            with self.assertRaises(SystemExit):
                check_unix.check_platform("macos-arm64")

    def test_dependency_checks_use_exact_wheel_pins(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            lock = path / "requirements.txt"
            wheel = path / "demo_pkg-1.0-py3-none-any.whl"
            lock.write_text("demo-pkg==1.0 --hash=sha256:wrong\n")
            release = SimpleNamespace(digest=digest)
            with patch.object(package_unix, "LOCK", lock):
                def pins():
                    return list(package_unix.dependency_pins(release, path, "linux-x86_64"))

                with self.assertRaisesRegex(ValueError, "Missing dependencies"):
                    pins()
                wheel.write_bytes(b"mismatched")
                with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                    pins()
                lock.write_text(f"demo-pkg==1.0 --hash=sha256:{digest(wheel)}\n")
                self.assertEqual(pins(), [(wheel, "demo-pkg==1.0", digest(wheel))])

    def test_server_artifact_must_match_source_and_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "one").mkdir()
            (root / "two").mkdir()
            (root / "bin").mkdir()
            (root / "bin/tn-llama").write_bytes(b"unexpected server")
            (root / "bin/SHA256SUMS").write_text("wrong  tn-llama\n")
            marker = root / "bin/COMMIT"
            marker.write_text("other\n")
            release = SimpleNamespace(digest=digest)
            with self.assertRaisesRegex(ValueError, "different commits"):
                package_unix.stage_server(release, root, root / "one", "release")
            marker.write_text("release\n")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                package_unix.stage_server(release, root, root / "two", "release")

    def test_server_requires_provenance_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "bin").mkdir()
            (root / "out").mkdir()
            (root / "bin/tn-llama").write_bytes(b"unidentified server")
            with self.assertRaises(FileNotFoundError):
                package_unix.stage_server(None, root, root / "out", "release")

    def test_intel_wheel_requires_portable_linkage(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cryptography.whl"
            with zipfile.ZipFile(path, "w") as wheel:
                wheel.writestr("cryptography/hazmat/bindings/_rust.abi3.so", b"")
            own = "@rpath/cryptography.hazmat.bindings._rust.abi3.so"
            system = " /usr/lib/libSystem.dylib"
            library = f" {own} (compatibility version 0.0.0, current version 0.0.0)"
            for identity, links in (("name", system), ("name\n" + own, library + "\n" + system)):
                with patch.object(package_unix, "command", side_effect=[identity, "name\n" + links]):
                    package_unix.check_static_openssl(path)
            for link in (library, " /usr/local/lib/libcrypto.dylib", " @rpath/libssl.dylib"):
                with patch.object(package_unix, "command", side_effect=["name", "name\n" + link]):
                    with self.assertRaises(ValueError):
                        package_unix.check_static_openssl(path)


if __name__ == "__main__":
    unittest.main()
