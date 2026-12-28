"""Provision the policy compiler for release tests on hosted runners."""

import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import urllib.request


VERSION = "v1.18.2"
HASHES = {
    "linux_amd64_static": "9903e5125ac281104f2c4b7371d10cc3b74a98933743fcbfc174f9bf0ab20de8",
    "linux_arm64_static": "9cad2e67d375aded483823349173fe100d9701d37635908edadeb0298603c58c",
    "darwin_arm64_static": "3ffa2af6a3b9ccff5d171d061d27990db5ad8cc5c10214c7eeeabc0f29ca11cf",
    "windows_amd64.exe": "b9022224ee660c87cc35ce957c21c352fa57b267d71fb4e1ce779a38e107c9df",
}


def compiler(directory):
    cpu = platform.machine().lower()
    arch = "arm64" if cpu in ("arm64", "aarch64") else "amd64"
    if sys.platform == "darwin" and arch == "amd64":
        subprocess.run(["go", "install", f"github.com/open-policy-agent/opa@{VERSION}"],
                       env=dict(os.environ, GOBIN=str(directory)), check=True)
        return directory / "opa"
    key = "windows_amd64.exe" if os.name == "nt" else f"{sys.platform}_{arch}_static"
    path = directory / ("opa.exe" if os.name == "nt" else "opa")
    url = f"https://github.com/open-policy-agent/opa/releases/download/{VERSION}/opa_{key}"
    with urllib.request.urlopen(url, timeout=90) as response, path.open("wb") as out:
        shutil.copyfileobj(response, out)
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != HASHES[key]:
            raise ValueError("OPA compiler digest mismatch")
    path.chmod(0o755)
    return path


if __name__ == "__main__":
    path = compiler(Path(os.environ["RUNNER_TEMP"]))
    subprocess.run([path, "version"], check=True)
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf8") as env:
        print(f"TN_OPA={path}", file=env)
