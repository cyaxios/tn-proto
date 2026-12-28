"""Authorize the aggregate and mandatory actions before sending rows to DuckDB."""

from dataclasses import asdict
from pathlib import Path

from tn.policy import OpaEvaluator, PolicyDenied

from .policy import PolicyError, require

RULES = Path(__file__).with_name("aggregate.wasm")
RULES_SHA256 = "035c232a0810a7963e0855694b05223238a9cfd6a40867c5e6c9ad2edf4c1ac1"
ENTRYPOINT = "tn/duckdb/decision"


def load_rules() -> OpaEvaluator:
    try:
        return OpaEvaluator.from_file(RULES, sha256=RULES_SHA256, entrypoint=ENTRYPOINT)
    except PolicyDenied as exc:
        raise PolicyError("cannot load DuckDB policy") from exc


def _request(source, metric, audience):
    policy = source.data.policies[0]
    binding = source.data.dataset_bindings[0]
    require(len(binding.contracts) == 1, "expected one table contract")
    allowed = source.data.governance.allowed_destinations()
    metadata = {"policy", "policy_revision", "instruction", "allowed_destinations"}
    return {
        "authority": policy.governed_by,
        "policy": policy.policy_ref,
        "revision": policy.revision_id,
        "selected_revision": binding.contracts[0].revision_id,
        "terms": {k: v for k, v in policy.fields.items() if k not in metadata},
        "rule": asdict(source.rule),
        "application": source.use.application,
        "operation": source.use.operation,
        "purpose": source.use.purpose,
        "destination": audience,
        "destinations": sorted(allowed) if allowed is not None else None,
        "dataset": binding.dataset,
        "columns": sorted(metric.columns(binding.dataset)),
        "metric": asdict(metric),
    }


def _actions(rule, audience):
    actions = []
    if rule.metric.key:
        actions.append({"action": "unique_non_null", "field": rule.metric.key})
    if audience == "public":
        actions.append({"action": "minimum_count", "rows": rule.public_minimum})
    actions.append({"action": "round_half_even", "decimals": rule.decimals})
    actions.append({"action": "credit", "source": rule.credit})
    return actions


def authorize(evaluator, sources, audience):
    """Check every table's required actions and combine the public row minima."""
    metric = sources[0].rule.metric
    for source in sources:
        request = _request(source, metric, audience)
        try:
            evaluator.require(request, actions=_actions(source.rule, audience))
        except PolicyDenied as exc:
            raise PolicyError("DuckDB operation or required actions refused") from exc
    if audience == "public":
        return max(source.rule.public_minimum for source in sources)
    return None
