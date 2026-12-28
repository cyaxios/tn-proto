"""Exercise the installed TN release under both governance layouts."""

import os
from xml.etree import ElementTree

from build import LLAMA, LOCK, OUT, PROTO, PYTHON, ROOT, VERSION, environment, run
from check import check_server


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
        "-c", LOCK)
    run("uv", "pip", "check", "--python", PYTHON)
    for layout, cache in (("inline", "off"), ("split", "on")):
        installed_suites(layout, cache)


def installed_suites(layout, cache):
    guide = PROTO / "python/examples/polars_guide"
    duckdb = ROOT / "tn-duckdb"
    postgres = ROOT / "tn-postgres"
    paths = [duckdb / "examples", postgres / "examples", guide]
    env = dict(os.environ, TN_GOVERNANCE_LAYOUT=layout, TN_GOVERNANCE_CACHE=cache,
               TN_STATE_DIR=str(OUT / "test-state" / layout),
               PYTHONPATH=os.pathsep.join(map(str, paths)), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    print(f"Installed TN tests with layout={layout}, cache={cache}", flush=True)
    suite(env, layout, PROTO / "python/tests", LLAMA / "tests", duckdb / "tests",
          postgres / "tests", guide, PROTO / "python/examples/governed_types/check_statement.py")
    suite(env, f"polars-{layout}", "--import-mode=importlib", ROOT / "tn-polars/tests")


def suite(env, name, *targets):
    report = OUT / f"tests-{name}.xml"
    run(PYTHON, "-B", "-s", "-m", "pytest", "-q", "-rs", "--tb=short", "-p", "no:cacheprovider",
        "--junitxml", report, *targets, cwd=OUT, env=env)
    if ElementTree.parse(report).find(".//skipped") is not None:
        raise SystemExit(f"Review skipped release tests in {report}.")


def main():
    environment()
    keep = {"TN_OPA", "TN_POLARS_OPA", "TN_TEST_POSTGRES_DSN"}
    for name in list(os.environ):
        if name.startswith("TN_") and name not in keep:
            del os.environ[name]
    os.environ["TN_STATE_DIR"] = str(OUT / "test-state")
    rust_tests()
    python_tests()
    check_server(OUT / "standalone/bin/llama-server.exe", VERSION)


if __name__ == "__main__":
    main()
