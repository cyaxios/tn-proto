"""Local rules for inspecting signed Unity metadata and requesting sealed sources."""

from pathlib import Path

from tn.policy import OpaEvaluator, PolicyDenied

from .unity import CatalogError

RULES = Path(__file__).with_name("access.wasm")
RULES_SHA256 = "5835ef07ca4e7c69485e6fa69a63520197f7d8403862865903e082bb7c549549"


def _use(use):
    return {"application": use.application, "purpose": use.purpose, "operation": use.operation}


class CatalogAccess:
    def __init__(self, authority):
        self.authority = authority
        try:
            self._rules = OpaEvaluator.from_file(
                RULES, sha256=RULES_SHA256, entrypoint="tn/catalog/decision",
            )
        except PolicyDenied as exc:
            raise CatalogError("Cannot load catalog rules") from exc

    def _require(self, request, action):
        try:
            self._rules.require({**request, "authority": self.authority}, actions=[action])
        except PolicyDenied as exc:
            raise CatalogError("Catalog access or required action refused") from exc

    def inspect(self, obj, expected_id, group):
        self._require({
            "operation": "inspect_metadata",
            "writer": obj.writer,
            "object_id": obj.id,
            "expected_id": expected_id,
            "object_type": obj.object_type,
            "group": group,
        }, {"action": "open_group", "group": group})

    def resolve(self, selection, policy, use):
        record = selection.record
        contract, = record.contracts
        self._require({
            "operation": "resolve_source",
            "writer": record.writer,
            "dataset": selection.dataset,
            "scope": contract.scope,
            "revision": policy.revision_id,
            "selected_revision": contract.revision_id,
            "groups": record.source_groups,
            "source_id": record.source_object_id,
            "selected_source_id": selection.source_object_id,
            "use": _use(use),
            "eligible_uses": [_use(allowed) for allowed in record.eligible_uses],
        }, {"action": "verify_source", "id": selection.source_object_id, "groups": record.source_groups})
