"""Policy decisions shared by TN adapters. Only load trusted, compiled OPA artifacts."""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from ._native import PolicyEvaluator
from .governed import Governance, UseContext, UseDenied


class PolicyDenied(Exception):
    """A policy could not authorize the requested operation."""


@dataclass(frozen=True)
class Decision:
    """The ID correlates equal requests. It does not prove permission or completed actions."""

    allow: bool
    reason: str
    decision_id: str
    actions: tuple[dict, ...] = ()


class OpaEvaluator:
    """Run a compiled Rego entrypoint locally with isolated state per decision."""

    def __init__(self, evaluator: PolicyEvaluator):
        self._evaluator = evaluator

    @classmethod
    def from_bytes(cls, wasm: bytes, data: bytes = b"{}", *, entrypoint: str | None = None) -> Self:
        """Use the exact bytes verified by the caller's policy resolver."""
        try:
            return cls(PolicyEvaluator(wasm, data, entrypoint))
        except (TypeError, ValueError) as exc:
            raise PolicyDenied(f"Cannot load OPA policy: {exc}") from exc

    @classmethod
    def from_file(cls, path: str | Path, *, sha256: str, entrypoint: str,
                  data: bytes = b"{}") -> Self:
        """Load a standalone policy pinned independently of the file."""
        try:
            wasm = Path(path).read_bytes()
        except OSError as exc:
            raise PolicyDenied("Cannot read OPA policy") from exc
        if hashlib.sha256(wasm).hexdigest() != sha256:
            raise PolicyDenied("Unexpected OPA policy digest")
        return cls.from_bytes(wasm, data, entrypoint=entrypoint)

    def decide(self, request: dict) -> Decision:
        try:
            raw = json.dumps(request, sort_keys=True, allow_nan=False).encode()
            result = json.loads(self._evaluator.decide(raw))
        except (TypeError, ValueError, RecursionError) as exc:
            raise PolicyDenied("Invalid OPA decision or request") from exc
        return Decision(
            result["allow"], result["reason"], hashlib.sha256(raw).hexdigest()[:16],
            tuple(result["actions"]),
        )

    def require(self, request: dict, *, actions: Sequence[dict] = ()) -> None:
        """Verify permission and the exact ordered operations this adapter will perform."""
        decision = self.decide(request)
        if decision.allow is not True:
            raise PolicyDenied("Operation refused by policy")
        try:
            expected = json.dumps(actions, sort_keys=True, allow_nan=False)
            actual = json.dumps(decision.actions, sort_keys=True, allow_nan=False)
        except (ValueError, TypeError, RecursionError) as exc:
            raise PolicyDenied("Invalid required actions") from exc
        if actual != expected:
            raise PolicyDenied("Missing or unsupported required actions")


@dataclass(frozen=True)
class PolicyGate:
    """Require the exact action sequence an adapter implements, for every signed input."""

    evaluator: OpaEvaluator
    use: UseContext
    destination: str

    def require(self, policies: Sequence[Governance], operation: str, columns: dict[str, str],
                *, actions: tuple[str, ...] = ()) -> None:
        if not policies:
            raise UseDenied(f"No signed policy for {operation}")
        required = tuple({"action": name} for name in actions)
        for policy in policies:
            try:
                self.evaluator.require({
                    "policy": policy.policy_ref,
                    "authority": policy.governed_by,
                    "revision": policy.revision_id,
                    "application": self.use.application,
                    "purpose": self.use.purpose,
                    "destination": self.destination,
                    "operation": operation,
                    "columns": columns,
                }, actions=required)
            except PolicyDenied as exc:
                raise UseDenied(f"Cannot evaluate {operation}") from exc
