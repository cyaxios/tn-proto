"""Polars audience rules for the shared TN policy evaluator."""

import json
from pathlib import Path

from tn.policy import Decision, OpaEvaluator, PolicyDenied


def _audiences(data: bytes) -> frozenset[str]:
    policy = json.loads(data)
    for key in ("tn_polars", "policy", "audiences"):
        if not isinstance(policy, dict):
            raise PolicyDenied("Invalid Polars policy data")
        policy = policy.get(key, {})
    if not isinstance(policy, dict) or any(
        not name.strip() or not isinstance(level, str)
        or level not in {"public", "internal", "confidential"}
        for name, level in policy.items()
    ):
        raise PolicyDenied("invalid audience configuration in the OPA policy")
    return frozenset(policy)


class OpaWasmEvaluator:
    """Evaluate a Polars policy and its possible onward destinations."""

    def __init__(self, wasm_path, data_path):
        self._initialize(Path(wasm_path).read_bytes(), Path(data_path).read_bytes())

    @classmethod
    def from_bytes(cls, wasm_bytes, data_bytes):
        """Use the exact artifact bytes verified by the edition resolver."""
        instance = cls.__new__(cls)
        instance._initialize(bytes(wasm_bytes), bytes(data_bytes))
        return instance

    def _initialize(self, wasm_bytes, data_bytes):
        self._evaluator = OpaEvaluator.from_bytes(wasm_bytes, data_bytes)
        self._audiences = _audiences(data_bytes)

    def decide(self, policy_input) -> Decision:
        return self._evaluator.decide(policy_input)

    def other_destinations(self, approved_release):
        """Check other configured audiences without issuing releases or invoking actions."""
        if approved_release["operation"] != "release":
            raise PolicyDenied("expected a release request")
        if self._audiences and approved_release["audience"] not in self._audiences:
            raise PolicyDenied("expected a release for a configured audience")
        allowed = set()
        for target in self._audiences - {approved_release["audience"]}:
            decision = self._evaluator.decide({**approved_release, "audience": target})
            if decision.allow and not decision.actions:
                allowed.add(target)
        return allowed
