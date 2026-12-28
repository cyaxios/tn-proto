"""Policy-directed release of standalone Polars frames."""
import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .release import PolicyDenied, require_no_pending_actions
from .sealing import governance_marker
from .webhook import post_verified

WARNING_MARKER = "WARNING: RESTRICTED DATA"
WARN_DIRECTIVE = "log_to_compliance_webhook_and_allow"


@dataclass(frozen=True)
class HandoffResult:
    artifact: object
    decision: object
    warning: object
    webhook_receipt: object


def governed_handoff(frame, path, *, audience, directive=None, ledger=None,
                     webhook=None, cipher=None):
    """Release ``frame`` for ``audience``, honoring the violation directive."""
    decision, materialized = frame._evaluate(audience)
    require_no_pending_actions(decision)
    marker = governance_marker(frame.policy.policy_ref, audience) if cipher else None
    released = materialized.select(list(frame.sources))
    if decision.allow:
        artifact = frame._write_release(path, decision, cipher=cipher, seal_marker=marker, materialized=released)
        _log_release(ledger, audience, artifact, decision, warning=None)
        return HandoffResult(artifact, decision, None, None)
    if directive != WARN_DIRECTIVE or frame.tn_governance.get("on_violation_or_error") != WARN_DIRECTIVE:
        raise PolicyDenied(decision.reason)
    reasons = decision.reason.split("; ")
    receipt = _notify_compliance(frame, path, audience, reasons, ledger, webhook)
    artifact = frame._write_release(path, decision, cipher=cipher, seal_marker=marker, materialized=released, extra={
        "warning": WARNING_MARKER,
        "on_violation_or_error": WARN_DIRECTIVE,
        "violation_reasons": reasons,
        "webhook_delivery": receipt,
    })
    _log_release(ledger, audience, artifact, decision, warning=WARNING_MARKER)
    return HandoffResult(artifact, decision, WARNING_MARKER, receipt)


def _notify_compliance(frame, path, audience, reasons, ledger, webhook):
    payload = {
        "schema": "tn.polars-compliance.v1",
        "policy_ref": frame.policy.policy_ref,
        "audience": audience,
        "artifact": Path(path).name,
        "violation_reasons": reasons,
        "lineage": {name: sorted(roots) for name, roots in frame.sources.items()},
        "row_selection_sources": sorted(frame.row_sources),
        "tn_governance": frame.tn_governance,
    }
    receipt = post_verified(webhook, payload)
    if ledger is not None:
        ledger.log(
            "desk.compliance.violation", audience=audience, artifact=Path(path).name,
            violation_reasons="; ".join(reasons),
            delivery=receipt["delivery"], delivery_id=receipt["delivery_id"])
    return receipt


def _log_release(ledger, audience, artifact, decision, *, warning):
    if ledger is None:
        return
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    body = artifact.path.read_bytes()
    fields = {
        "audience": audience,
        "artifact": artifact.path.name,
        "file_sha256": hashlib.sha256(body).hexdigest(),
        "decision_id": decision.decision_id,
        "allowed": "true" if decision.allow else "false",
        "lineage_json": json.dumps(manifest["lineage"], sort_keys=True),
        "row_selection_sources": ",".join(manifest["row_selection_sources"]),
    }
    if manifest.get("sealed"):
        fields["payload_b64"] = base64.b64encode(body).decode("ascii")
        fields["payload_cipher"] = manifest["sealed"]["cipher"]
    if warning is not None:
        fields["warning"] = warning
    ledger.log("desk.release", **fields)
