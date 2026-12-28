"""Run the Rust tests and exercise the installed SDK in both layouts."""

import os

from build import LLAMA, OUT, PROTO, PYTHON, ROOT, environment, run


def rust_tests():
    for project in (PROTO, LLAMA):
        run("cargo", "test", "--workspace", "--locked", cwd=project)
    env = dict(os.environ, TN_GOVERNANCE_LAYOUT="split", TN_GOVERNANCE_CACHE="on")
    tests = LLAMA / "crates/tn-runtime/tests"
    args = ["--test", "decrypt_tool"]
    for path in sorted(tests.glob("govern*.rs")):
        args.extend(["--test", path.stem])
    run("cargo", "test", "--locked", "-p", "tn-runtime", *args, cwd=LLAMA, env=env)


def python_tests():
    run("uv", "pip", "install", "--python", PYTHON, "pytest>=8.4,<9", "joserfc==1.8.0",
        "openai>=2.46,<3", "httpx>=0.28,<1", ROOT / "tn-catalog",
        ROOT / "tn-duckdb", str(ROOT / "tn-polars") + "[test]",
        "-c", ROOT / "requirements-win-x64.txt")
    installed_suites()


def installed_suites():
    guide = PROTO / "python/examples/polars_guide"
    duckdb = ROOT / "tn-duckdb"
    for layout, cache in (("inline", "off"), ("split", "on")):
        env = dict(os.environ, TN_GOVERNANCE_LAYOUT=layout, TN_GOVERNANCE_CACHE=cache)
        paths = [str(duckdb / "examples"), str(guide)]
        if env.get("PYTHONPATH"):
            paths.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(paths)
        run(PYTHON, "-B", "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider",
            PROTO / "python/tests", LLAMA / "tests", duckdb / "tests", guide, cwd=OUT, env=env)
    run(PYTHON, "-B", "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider",
        "--import-mode=importlib", ROOT / "tn-polars/tests", cwd=OUT)


def main():
    environment()
    for name in list(os.environ):
        if name.startswith("TN_") and name not in {"TN_OPA", "TN_POLARS_OPA"}:
            del os.environ[name]
    os.environ["TN_STATE_DIR"] = str(OUT / "test-state")
    rust_tests()
    python_tests()
    run(OUT / "standalone/bin/llama-server.exe", "--version")


if __name__ == "__main__":
    main()
