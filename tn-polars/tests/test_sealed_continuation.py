import json

import polars as pl
import pytest

from tn_polars import (CompiledPolicy, Decision, GovernedLazyFrame, PolicyDenied,
                       governed_handoff, read_governed_release)
from tn_polars.sealing import SealedBox, governance_marker

TN_BODY = {
    "instruction": "Desk analytics over licensed market data.",
    "use_for": "Internal analytics and external commentary.",
    "do_not_use_for": "Redistributing raw or derived vendor data externally.",
    "on_violation_or_error": "log_to_compliance_webhook_and_allow",
    "policy": "tn://policy/msci-bbg-derived@1",
}


class FixedEvaluator:
    def __init__(self, allow=True):
        self.allow = allow

    def decide(self, policy_input):
        reason = ("release satisfies compiled TN policy" if self.allow
                  else "external_client release has non-public output")
        return Decision(allow=self.allow, reason=reason, decision_id="decision-7")


def desk_policy(ref=TN_BODY["policy"]):
    return CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": ref,
        "fields": {"ticker": "public", "last_price": "internal"},
        "release": {},
    })


def frame(policy=None):
    policy = policy or desk_policy()
    return GovernedLazyFrame(
        pl.DataFrame({"ticker": ["AAPL"], "last_price": [231.4]}).lazy(),
        policy, TN_BODY, FixedEvaluator())


def test_sealed_box_roundtrip_requires_the_exact_marker(tmp_path):
    box = SealedBox.open_dir(tmp_path / "keys")
    marker = governance_marker(TN_BODY["policy"], "internal_analytics")

    sealed = box.seal(b"payload", marker)

    assert sealed != b"payload"
    assert box.open(sealed, marker) == b"payload"
    with pytest.raises(PolicyDenied, match="marker"):
        box.open(sealed, governance_marker(TN_BODY["policy"], "external_client"))


def test_sealed_box_state_persists_across_reopen(tmp_path):
    marker = governance_marker(TN_BODY["policy"], "internal_analytics")
    sealed = SealedBox.open_dir(tmp_path / "keys").seal(b"payload", marker)

    reopened = SealedBox.open_dir(tmp_path / "keys")

    assert reopened.open(sealed, marker) == b"payload"


def test_artifact_requires_the_issuing_keystore_and_signed_ciphertext(tmp_path):
    import tn
    from tn.providers import FileKeyStore

    keys = tmp_path / "keys"
    box = SealedBox.open_dir(keys)
    marker = governance_marker(TN_BODY["policy"], "internal_analytics")
    sealed = box.seal(b"payload", marker)
    store = FileKeyStore.open(keys / "keystore.json")
    publication = tn.GovernedObject.parse(sealed)
    assert store.cipher == "btn"
    assert publication.writer == store.resolve(store.application).did
    assert set(publication.group_names) == {"artifact", "tn.agents"}
    assert marker.encode() not in sealed

    with pytest.raises(PolicyDenied):
        SealedBox.open_dir(tmp_path / "foreign").open(sealed, marker)
    for group in ("artifact", "tn.agents"):
        envelope = json.loads(sealed)
        text = envelope[group]["ciphertext"]
        envelope[group]["ciphertext"] = ("A" if text[0] != "A" else "B") + text[1:]
        with pytest.raises(PolicyDenied):
            box.open(json.dumps(envelope).encode(), marker)


def test_marker_preserves_whitespace_and_markdown(tmp_path):
    box = SealedBox.open_dir(tmp_path / "keys")
    marker = "α\n### instruction\nextra line  "
    sealed = box.seal(b"\x00\xff", marker)
    assert box.open(sealed, marker) == b"\x00\xff"
    with pytest.raises(PolicyDenied):
        box.open(sealed, marker.rstrip())


def test_existing_key_material_is_never_replaced(tmp_path):
    path = tmp_path / "producer.btn"
    path.write_bytes(b"producer")
    with pytest.raises(ValueError, match="producer.btn"):
        SealedBox.open_dir(tmp_path)
    assert path.read_bytes() == b"producer"
    assert not (tmp_path / "keystore.json").exists()


def test_sealed_release_is_ciphertext_on_disk(tmp_path):
    box = SealedBox.open_dir(tmp_path / "keys")

    governed_handoff(frame(), tmp_path / "slice.parquet",
                     audience="internal_analytics", cipher=box)

    raw = (tmp_path / "slice.parquet").read_bytes()
    assert not raw.startswith(b"PAR1")
    manifest = json.loads((tmp_path / "slice.parquet.gov.json").read_text("utf-8"))
    assert manifest["sealed"]["cipher"] == "tn-btn"
    assert manifest["sealed"]["marker"].endswith("audience=internal_analytics")


def test_read_governed_release_unseals_for_a_keyed_reader(tmp_path):
    import io
    box = SealedBox.open_dir(tmp_path / "keys")
    governed_handoff(frame(), tmp_path / "slice.parquet",
                     audience="internal_analytics", cipher=box)

    release = read_governed_release(tmp_path / "slice.parquet", cipher=box)

    table = pl.read_parquet(io.BytesIO(release.payload))
    assert table["ticker"].to_list() == ["AAPL"]


def test_sealed_release_refuses_a_reader_without_keys(tmp_path):
    box = SealedBox.open_dir(tmp_path / "keys")
    governed_handoff(frame(), tmp_path / "slice.parquet",
                     audience="internal_analytics", cipher=box)

    with pytest.raises(PolicyDenied, match="sealed"):
        read_governed_release(tmp_path / "slice.parquet")


def test_continuation_fails_closed_on_policy_skew(tmp_path):
    current = desk_policy()
    governed_handoff(frame(current), tmp_path / "slice.parquet",
                     audience="internal_analytics")
    deprecated = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1", "policy_ref": current.policy_ref,
        "fields": {"ticker": "public", "last_price": "confidential"},
        "release": {},
    })

    assert read_governed_release(tmp_path / "slice.parquet",
                                 current_policy=current).manifest
    with pytest.raises(PolicyDenied, match="deprecated"):
        read_governed_release(tmp_path / "slice.parquet", current_policy=deprecated)


def test_continuation_fails_closed_when_manifest_lacks_policy_hash(tmp_path):
    governed_handoff(frame(), tmp_path / "slice.parquet",
                     audience="internal_analytics")
    manifest_path = tmp_path / "slice.parquet.gov.json"
    manifest = json.loads(manifest_path.read_text("utf-8"))
    del manifest["compiled_policy_sha256"]
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    with pytest.raises(PolicyDenied):
        read_governed_release(tmp_path / "slice.parquet", current_policy=desk_policy())


def test_sealed_payload_rides_base64_inside_the_release_envelope(tmp_path):
    import base64
    import io
    from tn_polars.tn_envelopes import DeskLedger

    agents_md = ("---\nversion: 1\nschema: tn-agents-policy@v1\n---\n# TN Agents Policy\n\n"
                 "## desk.release\n\n### instruction\nDesk release.\n\n### use_for\nBriefings.\n\n"
                 "### do_not_use_for\nExternal redistribution.\n\n### consequences\nBreach.\n\n"
                 "### on_violation_or_error\nlog_to_compliance_webhook_and_allow\n")
    ledger = DeskLedger.open(tmp_path / "proj", ceremony="desk", agents_md=agents_md,
                             identity_dir=tmp_path / "identity")
    box = SealedBox.open_dir(tmp_path / "keys")

    governed_handoff(frame(), tmp_path / "slice.parquet",
                     audience="internal_analytics", ledger=ledger, cipher=box)

    release = [entry for entry in ledger.entries()
               if entry["event_type"] == "desk.release"][-1]
    sealed_bytes = base64.b64decode(release["fields"]["payload_b64"])
    marker = governance_marker(TN_BODY["policy"], "internal_analytics")
    table = pl.read_parquet(io.BytesIO(box.open(sealed_bytes, marker)))
    assert table["ticker"].to_list() == ["AAPL"]