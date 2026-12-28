"""Verify the native server build checks without compiling llama.cpp."""

from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import server_unix


class PinnedServer(unittest.TestCase):
    def test_patch_applies_to_vendored_line_endings(self):
        root = Path(__file__).resolve().parents[1]
        names = ["CMakeLists.txt", "common/build-info.cpp.in", "tools/server/CMakeLists.txt",
                 "tools/server/server-context.cpp", "tools/server/server-context.h",
                 "tools/server/server-task.h", "tools/server/server.cpp"]
        with tempfile.TemporaryDirectory() as workspace:
            source = Path(workspace).resolve()
            with tarfile.open(root / "vendor/llama.cpp.tar.gz") as archive:
                archive.extractall(source, members=[archive.getmember(n) for n in names], filter="data")
            version = (root / "VERSION").read_text().strip()
            server_unix.patch_llama(root, source, version)
            self.assertIn("TN_LLAMA_CONFIG", (source / "tools/server/server.cpp").read_text())
            self.assertIn(f"TN-Llama {version}", (source / "common/build-info.cpp.in").read_text())


class NativeLibraries(unittest.TestCase):
    def test_rust_static_library_order(self):
        flags = "-lc -lm -lrt -lpthread -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc"
        result = server_unix.link_flags("note: native-static-libs: " + flags + "\n")
        self.assertEqual(result.split(";"), flags.split())

    def test_apple_frameworks_stay_with_their_names(self):
        output = "native-static-libs: -lSystem -framework Security -framework CoreFoundation"
        self.assertEqual(server_unix.link_flags(output),
                         "-lSystem;-Wl,-framework,Security;-Wl,-framework,CoreFoundation")

    def test_missing_link_report(self):
        with self.assertRaises(ValueError):
            server_unix.link_flags("Finished release profile")

    def check_output(self, platform, libraries):
        with patch.object(server_unix.sys, "platform", platform):
            with patch.object(subprocess, "check_output", return_value=libraries):
                server_unix.verify_linkage(Path("tn-llama"))

    def test_linux_system_libraries(self):
        self.check_output("linux", "linux-vdso.so.1\nlibm.so.6 => /lib/libm.so.6\n")
        for library in ("libc.so.6 => not found", "libllama.so => /usr/local/lib/libllama.so"):
            with self.assertRaises(RuntimeError):
                self.check_output("linux", library)

    def test_macos_system_libraries(self):
        system = "tn-llama:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n"
        self.check_output("darwin", system)
        with self.assertRaises(RuntimeError):
            self.check_output("darwin", system + "\t@rpath/libggml.dylib\n")

    def test_unrelated_startup_error_cannot_pass_the_profile_check(self):
        failure = subprocess.CompletedProcess([], 1, b"", b"unknown startup option")
        with patch.object(subprocess, "run", return_value=failure):
            with self.assertRaises(RuntimeError):
                server_unix.verify_startup(Path("tn-llama"))


if __name__ == "__main__":
    unittest.main()