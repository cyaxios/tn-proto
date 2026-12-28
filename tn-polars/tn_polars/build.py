from hashlib import sha256
from io import BytesIO
import json
import os
import tarfile
from pathlib import Path

from tn.opa_build import compile_opa, compiler_path


_RULE = Path(__file__).with_name("tn_polars.rego")
_RULE_SHA256 = "cdae062549b7c233207601c3e6fe14834b724c318a626caa4a728fd3477f63d7"
_WASM_SHA256 = "c60d72f2a6303b5ab54a403b6f077b80f68a0be9e0262839cd5c4fca5e3e2709"
REGO = _RULE.read_text(encoding="utf8")
if sha256(REGO.encode()).hexdigest() != _RULE_SHA256:
    raise ValueError("Bundled Polars rules do not match the release")
ENTRYPOINT = "tn/polars/decision"

DEFAULT_AUDIENCES = {"public": "public", "internal": "confidential"}


def build_opa_wasm(policy, output_dir, audiences=None, *, operations=None):
    """Pair the Polars evaluator with the current policy data.

    ``audiences`` maps an audience name to its clearance level (public,
    internal, or confidential). The default preserves the original
    public/internal pair. ``operations`` explicitly enables additional adapter
    operations in this artifact; omitted means release only.
    """
    from .policy import CompiledPolicy
    policy = CompiledPolicy.from_dict(policy.to_dict())
    audiences = dict(DEFAULT_AUDIENCES if audiences is None else audiences)
    if any(not isinstance(name, str) or not name or not isinstance(level, str)
           or level not in {"public", "internal", "confidential"}
           for name, level in audiences.items()):
        raise ValueError("OPA audiences require nonempty names and supported clearance levels")
    output_dir = Path(output_dir)
    operations = ["release"] if operations is None else list(operations)
    if not operations or any(not isinstance(item, str) or not item for item in operations):
        raise ValueError("OPA artifact operations must be nonempty operation names")
    output_dir.mkdir(parents=True, exist_ok=True)
    policy_rego = output_dir / "tn_polars.rego"
    policy_data = output_dir / "data.json"
    bundle = output_dir / "bundle.tar.gz"
    policy_wasm = output_dir / "policy.wasm"
    policy_rego.write_text(REGO, encoding="utf-8")
    policy_data.write_text(json.dumps({"tn_polars": {"policy": {
        "policy_ref": policy.policy_ref,
        "fields": policy.fields,
        "release": policy.release,
        "audiences": audiences,
        "operations": sorted(set(operations)),
    }}}, indent=2), encoding="utf-8")
    wasm = _policy_module(policy_rego, policy_data, bundle)
    policy_wasm.write_bytes(wasm)
    return policy_wasm, policy_data


def _policy_module(rego, data, bundle):
    if sha256(REGO.encode()).hexdigest() != _RULE_SHA256:
        return compile_opa(rego, ENTRYPOINT, data=data, compiler=_opa_binary(), bundle=bundle)
    wasm = _RULE.with_suffix(".wasm").read_bytes()
    if sha256(wasm).hexdigest() != _WASM_SHA256:
        raise ValueError("Bundled Polars evaluator does not match the release")
    _write_bundle(bundle, wasm, rego, data)
    return wasm


def _write_bundle(path, wasm, rego, data):
    manifest = {"revision": "", "roots": [""], "rego_version": 1,
                "wasm": [{"entrypoint": ENTRYPOINT, "module": "/policy.wasm"}]}
    entries = {"data.json": data.read_bytes(), rego.name: rego.read_bytes(),
               "policy.wasm": wasm, ".manifest": json.dumps(manifest).encode()}
    with tarfile.open(path, "w:gz") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo("/" + name)
            info.size = len(content)
            archive.addfile(info, BytesIO(content))


def _opa_binary():
    configured = os.environ.get("TN_POLARS_OPA") or os.environ.get("TN_OPA")
    if configured:
        return configured
    bundled = Path(__file__).resolve().parents[1] / ".tools" / "opa.exe"
    if bundled.exists():
        return str(bundled)
    return compiler_path()
