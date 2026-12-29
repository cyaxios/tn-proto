"""Temporary keys, signed catalog and loopback server for the color example."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.request import ProxyHandler, build_opener

import tn
from tn._native.btn import PublisherState
from tn.signing import DeviceKey
from tn_llama_client import NativeOutputReader

SAMPLE_COLOR = "blue"
SCOPE = "color"
DESTINATION = "display"
PUBLISH = tn.UseContext("palette", SCOPE, "publish")
MODEL = tn.UseContext("tn-llama", SCOPE, "answer")
READ = tn.UseContext(DESTINATION, SCOPE, "read")
RULES = """---
version: 1
schema: tn-agents-policy@v1
---
## sample
### instruction
Read field_001 using decrypt_value. Submit the color value as one word with emit_governed_record. Call exactly one tool per turn. Return no prose.
### use_for
Reading a color for the display.
### do_not_use_for
Sharing data with other destinations.
### consequences
Withhold an unauthorized answer.
### on_violation_or_error
Stop and refuse the request.
"""
ADMIN = """## catalog
### instruction
Sign and verify the sample's policy and dataset records.
### use_for
Local catalog verification.
### do_not_use_for
Model requests.
### consequences
Withhold unverified records.
### on_violation_or_error
Stop the operation.
"""


def write(path, content):
    path.write_text(json.dumps(content), encoding="utf8")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def keys(writer, reader, groups):
    """Create a writer and a reader with separate identities for this run."""
    ceremony = "cer_" + secrets.token_hex(16)
    index = secrets.token_bytes(32)
    for home in (writer, reader):
        device = DeviceKey.generate()
        store = home / "keys"
        store.mkdir(parents=True)
        (store / "local.private").write_bytes(device.private_bytes)
        (store / "index_master.key").write_bytes(index)
        (home / ".tn/config").mkdir(parents=True)
        (home / ".tn/config/agents.md").write_text(ADMIN, encoding="utf8")
        write(home / "tn.yaml", {
            "ceremony": {"id": ceremony}, "device": {"device_identity": device.did},
            "keystore": {"path": "keys"}, "logs": {"path": "register.ndjson"},
            "groups": {g: {"policy": "private", "cipher": "btn", "index_epoch": 0} for g in groups},
        })
    # The local server reads BTN keys from files. Only the writer gets publishing state.
    for group in groups:
        state = PublisherState()
        for home in (writer, reader):
            (home / "keys" / f"{group}.btn.mykit").write_bytes(state.mint())
        (writer / "keys" / f"{group}.btn.state").write_bytes(state.to_bytes())
    return ceremony


def publish(session, root):
    """Authorize the local model and display to use one signed sample."""
    catalog, dag = tn.DatasetCatalog(), tn.PolicyDag()
    admin = session.policy("catalog")
    metadata = {"policy_revisions": [], "dataset_editions": [], "publications": []}
    inspect = tn.UseContext("palette", SCOPE, "inspect")

    def record(draft, group):
        sealed = session.seal(draft.into_draft(admin))
        metadata[group + "s"].append(sealed.wire)
        grant = session.governance(sealed).accept(
            use=inspect, groups=[group],
            decide=lambda ctx: ctx.writer == session.did and ctx.use_context == inspect,
        )
        return session.open(grant, [group])

    draft = tn.PolicyRevisionDraft.from_markdown(session.did, RULES, "colors.md", "sample", SCOPE)
    revision = tn.PolicyRevision.from_opened(record(draft, "policy_revision"))
    dag.admit(revision, lambda item, _: item.writer == session.did)
    policy = dag.select(revision.id, SCOPE, lambda item: item.writer == session.did)
    groups = {"field_001": {"color": SAMPLE_COLOR}}
    sample = session.seal(session.draft("sample", governance=policy).group("field_001", groups["field_001"]))
    edition = tn.DatasetEditionDraft(
        SCOPE, "colors", sample, ["field_001"], [tn.ContractBinding(revision.id, SCOPE)],
        [PUBLISH, MODEL, READ], "grant:display", [],
    )
    entry = tn.DatasetEdition.from_opened(record(edition, "dataset_edition"))
    catalog.admit(entry, dag, lambda item: item.writer == session.did)
    selection = catalog.select(SCOPE, "colors", entry.id, PUBLISH)
    value = session.receive(
        sample, use=PUBLISH, groups=["field_001"], selection=selection,
        decide=lambda ctx: ctx.writer == session.did and ctx.use_context == PUBLISH,
    )
    source = value.copy().policy_output("sample", groups, primary_group="field_001").release(
        to="tn-llama", use=PUBLISH, decide=lambda ctx: ctx.use_context == PUBLISH,
    )
    write(root / "catalog.json", metadata)
    return source, catalog, dag


def configure(root, binary, model, issuer, incoming, outgoing):
    use = {k: getattr(MODEL, k) for k in ("application", "purpose", "operation")}
    write(root / "runtime.json", {
        "version": "tn.llama.runtime.v2", "writer_authority": "group_capability",
        "expected_event_type": "sample", "allowed_input_groups": ["field_001"],
        "governed_objects": {
            "carried_policy": True, "native_reader_config_path": str(root / "input/tn.yaml"),
            "metadata_store_path": str(root / "catalog.json"), "use_context": use,
            "destinations": [DESTINATION], "trusted_writers": [issuer], "authority_writers": [issuer],
        },
        "report_contract": {
            "allowed_input_sections": ["field_001"], "output_event_type": "report.generated",
            "output_public_section": "default", "operation": MODEL.operation,
            "section_rules": {"field_001": {"propagate_source_governance": True}},
            "output_policy": {
                "instruction": "Return only the color name.", "use_for": "The named display.",
                "do_not_use_for": "Other destinations.", "consequences": "Withhold other reports.",
                "on_violation_or_error": "Refuse the release.",
            },
        },
        "input_index_key_path": str(root / "input/keys/index_master.key"),
        "ceremony_id": incoming, "governance_group": "tn.agents", "input_index_epoch": 0,
        "output_tn_config_path": str(root / "output/tn.yaml"),
        "output_reader_key_dir": str(root / "readback"),
        "output_index_key_path": str(root / "output/keys/index_master.key"),
        "output_ceremony_id": outgoing, "output_governance_group": "tn.agents", "output_index_epoch": 0,
        "audit_path": str(root / "audit.ndjson"), "raw_trace_dir": str(root / "traces"),
        "build_id": "tn-" + tn.__version__, "llama_source_revision": "3f545beccee69d9975f466ec7e45fd9aacd8ba90",
        "binary_sha256": sha256(binary), "model_sha256": sha256(model),
        "max_request_bytes": 4194304, "max_message_bytes": 32768, "max_active_sessions": 1,
        "max_chain_namespaces": 8, "final_max_tokens": 384,
    })


@contextmanager
def server(root, binary, model):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    token = secrets.token_hex(24)
    (root / "token").write_text(token, encoding="ascii")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("LLAMA_", "TN_LLAMA_"))}
    env.update(TN_LLAMA_CONFIG=str(root / "runtime.json"), TN_STATE_DIR=str(root / "state"))
    args = [
        binary, "-m", model, "--host", "127.0.0.1", "--port", str(port), "--parallel", "1",
        "--verbosity", "1", "--ctx-size", "8192", "--jinja", "--temp", "0", "--no-warmup", "--reasoning", "off",
        "--no-agent", "--no-ui", "--no-ui-mcp-proxy", "--no-context-shift", "--no-cache-prompt",
        "--cache-reuse", "0", "--no-cache-idle-slots", "--cache-ram", "0",
        "--api-key-file", str(root / "token"),
    ]
    local = build_opener(ProxyHandler({}))
    with subprocess.Popen(args, cwd=root, env=env, stdout=subprocess.DEVNULL) as process:
        try:
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError("TN-Llama exited before accepting requests")
                try:
                    with local.open(url + "/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except OSError:
                    pass
                time.sleep(0.5)
            else:
                raise TimeoutError("TN-Llama did not load the model")
            yield url, token
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()


@contextmanager
def local_reader(binary, model):
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        source_groups = ["tn.agents", "policy_revision", "dataset_edition", "field_001"]
        incoming = keys(root / "palette", root / "input", source_groups)
        outgoing = keys(root / "output", root / "display", ["tn.agents", "default"])
        (root / "traces").mkdir()
        (root / "readback").mkdir()
        for kit in (root / "output/keys").glob("*.btn.mykit"):
            (root / "readback" / kit.name).write_bytes(kit.read_bytes())
        writer = json.loads((root / "output/tn.yaml").read_text())["device"]["device_identity"]
        with (
            tn.Session.from_config(root / "palette/tn.yaml") as palette,
            tn.Session.from_config(root / "display/tn.yaml") as display,
        ):
            source, catalog, dag = publish(palette, root)
            configure(root, binary, model, palette.did, incoming, outgoing)
            reader = NativeOutputReader(
                display, expected_source=source, expected_source_view=palette.governance(source),
                expected_writer=writer, carried_policy=True, release_use=MODEL,
                use=READ, destination=DESTINATION, catalog=catalog, policy_dag=dag,
                decide=lambda ctx: ctx.use_context == READ and ctx.object_type == "report.generated",
            )
            with server(root, binary, model) as (url, token):
                yield reader, url, token
