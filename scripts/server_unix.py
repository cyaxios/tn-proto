"""Build the governed TN-Llama CPU server on Linux or macOS."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile


def prepare_llama(root, source, version):
    vendor = root / "vendor"
    pin = json.loads((vendor / "llama.cpp.json").read_text())
    source.mkdir(parents=True)
    with (vendor / "llama.cpp.tar.gz").open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != pin["sha256"]:
            raise ValueError("llama.cpp archive checksum mismatch")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as tar:
            tar.extractall(source, filter="data")

    patch_llama(root, source, version)
    return pin["commit"][:8]


def patch_llama(root, source, version):
    patch = root / "tn-llama/patches/llama.cpp/tn-governed-loop.patch"
    for relative in re.findall(r"^\+\+\+ b/(.+)$", patch.read_text(), re.MULTILINE):
        target = (source / relative).resolve()
        if not target.is_relative_to(source.resolve()):
            raise ValueError("Patch target outside the source archive")
        target.write_bytes(target.read_bytes().replace(b"\r\n", b"\n"))
    env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(source.parent))
    for flags in ([], ["--reverse", "--check"]):
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index", *flags, patch],
                       cwd=source, env=env, check=True)
    if "TN_LLAMA_CONFIG" not in (source / "tools/server/server.cpp").read_text():
        raise ValueError("Missing governed server entry point")

    template = source / "common/build-info.cpp.in"
    text = template.read_text()
    old = r'fprintf(stderr, "version: %s (build %d, commit %s)\n", llama_version, llama_build_number(), llama_commit());'
    new = rf'fprintf(stderr, "TN-Llama {version} (llama.cpp %s, commit %s)\n", llama_version, llama_commit());'
    if text.count(old) != 1:
        raise ValueError("Unexpected llama.cpp version template")
    template.write_text(text.replace(old, new))


def link_flags(output):
    matches = re.findall(r"native-static-libs:\s*([^\r\n]+)", output)
    if not matches:
        raise ValueError("Rust did not report native library dependencies")
    args = iter(shlex.split(matches[-1]))
    flags = []
    for item in args:
        if item == "-framework":
            item = "-Wl,-framework," + next(args)
        flags.append(item)
    return ";".join(flags)


def build_runtime(project, target, jobs):
    command = ["cargo", "rustc", "--locked", "--release", "--lib", "-p", "tn-runtime",
               "--jobs", jobs, "--target-dir", target, "--", "--print", "native-static-libs"]
    result = subprocess.run(command, cwd=project, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    print(result.stdout, flush=True)
    result.check_returncode()
    library = target / "release/libtn_runtime.a"
    if not library.is_file():
        raise FileNotFoundError(library)
    return library, link_flags(result.stdout)


def build_server(project, source, build, commit, jobs, library, flags):
    options = [
        "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_SHARED_LIBS=OFF",
        "-DLLAMA_BUILD_TESTS=OFF", "-DLLAMA_BUILD_EXAMPLES=OFF", "-DLLAMA_BUILD_TOOLS=ON",
        "-DLLAMA_BUILD_SERVER=ON", "-DLLAMA_BUILD_APP=OFF", "-DLLAMA_BUILD_UI=OFF",
        "-DLLAMA_USE_PREBUILT_UI=OFF", "-DOPENSSL_USE_STATIC_LIBS=TRUE",
        "-DGGML_NATIVE=OFF", "-DGGML_CUDA=OFF", "-DGGML_METAL=OFF", "-DGGML_OPENMP=OFF",
        "-DGGML_CCACHE=OFF", "-DGGML_BLAS=OFF", "-DLLAMA_TN_GOVERNED=ON",
        f"-DLLAMA_BUILD_COMMIT={commit}", f"-DLLAMA_TN_PROJECT_ROOT={project}",
        f"-DLLAMA_TN_RUNTIME_LIBRARY={library}", f"-DLLAMA_TN_RUNTIME_NATIVE_LIBS={flags}",
    ]
    subprocess.run(["cmake", "-S", source, "-B", build, "-G", "Ninja", *options], check=True)
    subprocess.run(["cmake", "--build", build, "--target", "llama-server",
                    "--parallel", jobs], check=True)
    return build / "bin/llama-server"


def verify_linkage(server):
    if sys.platform == "darwin":
        lines = subprocess.check_output(["otool", "-L", server], text=True).splitlines()[1:]
        system = ("/usr/lib/", "/System/Library/Frameworks/")
        unexpected = [line.strip() for line in lines if not line.strip().startswith(system)]
    else:
        lines = subprocess.check_output(["ldd", server], text=True).splitlines()
        system = ("linux-vdso.", "ld-linux-", "libc.", "libm.", "libdl.", "librt.",
                  "libpthread.", "libgcc_s.", "libstdc++.", "libutil.")
        unexpected = [line.strip() for line in lines if "not found" in line
                      or not Path(line.split()[0]).name.startswith(system)]
    if not lines or unexpected:
        raise RuntimeError(f"Unexpected server library dependencies: {unexpected}")


def verify_startup(server):
    command = [server, "-m", "missing-model.gguf", "--host", "127.0.0.1",
               "--parallel", "1", "--jinja", "--no-context-shift", "--no-cache-prompt",
               "--cache-reuse", "0", "--no-cache-idle-slots", "--no-ui", "--api-key", "test-only"]
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("TN_", "LLAMA_ARG_"))}
    result = subprocess.run(command, env=env, capture_output=True, timeout=30)
    if not result.returncode or b"TN_LLAMA_CONFIG must name" not in result.stdout + result.stderr:
        raise RuntimeError("The server must reject startup without a TN runtime configuration")


def verify(server, version, project):
    banner = subprocess.check_output([server, "--version"], stderr=subprocess.STDOUT, timeout=30)
    if not banner.startswith(f"TN-Llama {version} ".encode()):
        raise RuntimeError(f"Unexpected TN-Llama version: {banner[:160]!r}")
    rule = project / "crates/tn-runtime/src/report_policy.wasm"
    if rule.read_bytes() not in server.read_bytes():
        raise RuntimeError("Missing embedded report policy")
    verify_linkage(server)
    verify_startup(server)
    print(banner.decode().strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    args = parser.parse_args()
    if sys.platform not in ("linux", "darwin") or args.jobs < 1:
        parser.error("Use Linux or macOS and a positive job count")
    if sys.platform == "darwin":
        os.environ.setdefault("MACOSX_DEPLOYMENT_TARGET", "13.0")

    root, out = args.source.resolve(), args.out.resolve()
    version = (root / "VERSION").read_text().strip()
    if not re.fullmatch(r"\d{4}\.\d{2}\.\d{2}", version):
        raise ValueError("Invalid TN release version")
    project, source = root / "tn-llama", out / "llama-source"
    commit = prepare_llama(root, source, version)
    jobs = str(args.jobs)
    library, flags = build_runtime(project, out / "cargo", jobs)
    server = build_server(project, source, out / "build", commit, jobs, library, flags)
    destination = out / "bin/tn-llama"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(server, destination)
    verify(destination, version, project)


if __name__ == "__main__":
    main()
