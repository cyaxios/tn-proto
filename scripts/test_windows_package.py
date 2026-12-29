"""Checks for Windows offline dependency selection and installer compatibility."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check
import package


class WindowsInterpreter(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        self.platform = self.enterContext(patch.object(check.sysconfig, "get_platform", return_value="win-amd64"))
        self.gil = self.enterContext(patch.object(check.sysconfig, "get_config_var", return_value=0))

    def test_matching_minor(self):
        for minor in ("3.12", "3.13", "3.14"):
            with self.subTest(minor=minor), patch.object(check, "PYTHON_VERSION", minor):
                check.windows_python(minor)

    def test_package_built_for_another_minor(self):
        with patch.object(check, "PYTHON_VERSION", "3.13"):
            with self.assertRaisesRegex(SystemExit, "requires CPython 3.14"):
                check.windows_python("3.14")

    def test_unsupported_runtime(self):
        with patch.object(check, "PYTHON_VERSION", "3.11"):
            with self.assertRaises(SystemExit):
                check.windows_python()

    def test_incompatible_platform_or_free_threading(self):
        with patch.object(check, "PYTHON_VERSION", "3.14"):
            self.gil.return_value = 1
            with self.assertRaises(SystemExit):
                check.windows_python()
            self.gil.return_value = 0
            self.platform.return_value = "win-arm64"
            with self.assertRaises(SystemExit):
                check.windows_python()


class WindowsDependencies(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        self.lock = self.root / "requirements-win-x64.txt"

    def test_release_lock_covers_all_minors(self):
        lock = package.ROOT / "requirements-win-x64.txt"
        pins = [package.dependency_pins(lock, minor) for minor in check.WINDOWS_MINORS]
        for selected in pins:
            self.assertEqual(set(selected), set(pins[0]))
            for digest in selected.values():
                self.assertRegex(digest, r"^[a-f0-9]{64}$")
        duckdb, = (pin for pin in pins[0] if pin.startswith("duckdb=="))
        self.assertEqual(len({p[duckdb] for p in pins}), len(pins))

    def test_wrong_binary_fails_even_with_correct_package_version(self):
        wheel = self.root / "sample-1.0-cp312-cp312-win_amd64.whl"
        wheel.write_bytes(b"3.12")
        self.lock.write_text("".join(
            f'sample==1.0 ; python_version == "{v}" --hash=sha256:{hashlib.sha256(v.encode()).hexdigest()}\n'
            for v in ("3.12", "3.13")
        ))
        with patch.object(package, "ROOT", self.root):
            with patch.object(package, "PYTHON_VERSION", "3.12"):
                package.verify_dependencies(self.root)
            with patch.object(package, "PYTHON_VERSION", "3.13"):
                with self.assertRaisesRegex(ValueError, "damaged dependency"):
                    package.verify_dependencies(self.root)

    def test_duplicate_or_unknown_pin_rejected(self):
        pin = "sample==1.0 --hash=sha256:" + "a" * 64 + "\n"
        self.lock.write_text(pin * 2)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            package.dependency_pins(self.lock, "3.12")
        self.lock.write_text(pin.replace(" --hash", ' ; python_version == "3.98" --hash'))
        with self.assertRaisesRegex(ValueError, "Unexpected dependency marker"):
            package.dependency_pins(self.lock, "3.12")


if __name__ == "__main__":
    unittest.main()
