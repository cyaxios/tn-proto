"""Authorize the signed storage use before sending publication bytes."""

from pathlib import Path

from tn import governed as g
from tn.policy import OpaEvaluator, PolicyDenied
from tn_duckdb import Rule

RULES = Path(__file__).with_name("store.wasm")
RULES_SHA256 = "684809416fbe3564315e4831f90c37694c1259257c719a3500cabf2b259ae912"


def _terms(policy):
    return {k: v for k, v in policy.fields.items() if k not in ("policy", "policy_revision")}


def _request(session, selection, obj, destination):
    record = selection.record
    edition = session.verify(bytes(record.object))
    view = session.governance(obj)
    use = selection.use_context
    selection.verify_source(view, use, record.source_groups)
    policy = view.governance
    if len(record.contracts) != 1 or len(policy.policies) != 1 or policy.sources:
        raise PolicyDenied("Expected a single original signed table")
    rule = Rule.read(policy)
    expected = g.Governance.from_markdown(policy.governed_by, rule.markdown(), "table.md", "sql.table")
    return {
        "operation": use.operation,
        "application": use.application,
        "purpose": use.purpose,
        "destination": destination,
        "authority": edition.writer,
        "publisher": session.did,
        "writer": obj.writer,
        "object_type": obj.object_type,
        "groups": record.source_groups,
        "object_id": obj.id,
        "source_id": record.source_object_id,
        "dataset": record.dataset,
        "table": rule.table,
        "selected_revision": record.contracts[0].revision_id,
        "revision": policy.revision_id,
        "terms": _terms(policy),
        "supported_terms": _terms(expected),
    }


def authorize(session, wire, selection, destination):
    if not isinstance(selection, g.DatasetSelection):
        raise PolicyDenied("Expected a signed table selection")
    obj = session.verify(wire)
    if not obj.bound or obj.carried or sorted(obj.group_names) != ["input", "tn.agents"]:
        raise PolicyDenied("Expected a sealed table and governance")
    request = _request(session, selection, obj, destination)
    evaluator = OpaEvaluator.from_file(RULES, sha256=RULES_SHA256, entrypoint="tn/postgres/decision")
    evaluator.require(request, actions=[
        {"action": "insert_immutable", "id": obj.id, "destination": destination},
        {"action": "verify_bytes", "id": obj.id},
    ])
    return obj.id
