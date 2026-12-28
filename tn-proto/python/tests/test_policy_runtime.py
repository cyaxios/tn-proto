"""Exercise compiled Rego through the shared TN evaluator."""

import json
import os
import shutil
import subprocess
import tarfile
from concurrent.futures import ThreadPoolExecutor

import pytest

from tn.policy import Decision, OpaEvaluator, PolicyDenied


RULES = """
package ledger_rules
import rego.v1

decision := data.approval if {
    input.operation == "credit"
    input.destination == data.ledger
}

decision := {"allow": false, "reason": "wrong ledger"} if {
    input.operation == "credit"
    input.destination != data.ledger
}
"""
ACTIONS = [{"action": "reconcile", "fields": ["credited"]}, {"action": "record", "target": "audit"}]
APPROVAL = {"allow": True, "reason": "settlement", "actions": ACTIONS}
REQUEST = {"operation": "credit", "destination": "local"}


@pytest.fixture(scope="module")
def module_bytes(tmp_path_factory):
    opa = os.getenv("TN_OPA") or os.getenv("TN_POLARS_OPA") or shutil.which("opa")
    if not opa:
        pytest.fail("Set TN_OPA or put the OPA compiler on PATH to build the test policy")
    directory = tmp_path_factory.mktemp("ledger")
    (directory / "ledger.rego").write_text(RULES, encoding="utf-8")
    subprocess.run(
        [opa, "build", "-t", "wasm", "-e", "ledger_rules/decision", "-o", "ledger.tar.gz", "ledger.rego"],
        cwd=directory, check=True,
    )
    with tarfile.open(directory / "ledger.tar.gz") as archive:
        module, = (item for item in archive if item.name.endswith("policy.wasm"))
        with archive.extractfile(module) as stream:
            return stream.read()


def evaluator(module_bytes, approval=APPROVAL, ledger="local"):
    data = json.dumps({"approval": approval, "ledger": ledger}).encode()
    return OpaEvaluator.from_bytes(module_bytes, data)


def test_evaluation_needs_no_compiler_or_subprocess(module_bytes, monkeypatch):
    def reject_process(*args, **kwargs):
        pytest.fail("The application attempted to spawn an external evaluator")

    monkeypatch.delenv("TN_OPA", raising=False)
    monkeypatch.delenv("TN_POLARS_OPA", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(subprocess, "Popen", reject_process)
    policy = evaluator(module_bytes)
    accepted = policy.decide(REQUEST)
    assert isinstance(accepted, Decision)
    assert accepted.allow is True and accepted.reason == "settlement"
    assert accepted.actions == tuple(ACTIONS)
    refused = policy.decide(REQUEST | {"destination": "external"})
    assert refused.allow is False and refused.reason == "wrong ledger"
    assert refused.actions == ()
    assert accepted.decision_id and accepted.decision_id != refused.decision_id


def test_policy_data_is_private_to_each_evaluator(module_bytes):
    local = evaluator(module_bytes)
    regional = evaluator(module_bytes, ledger="regional")
    remote = REQUEST | {"destination": "regional"}
    assert local.decide(REQUEST).allow is True
    assert regional.decide(REQUEST).allow is False
    assert regional.decide(remote).allow is True
    assert local.decide(remote).allow is False


def test_shared_evaluator_isolates_concurrent_requests(module_bytes):
    policy = evaluator(module_bytes)
    requests = [REQUEST, REQUEST | {"destination": "external"}] * 16
    with ThreadPoolExecutor(max_workers=4) as pool:
        decisions = list(pool.map(policy.decide, requests))
    for request, decision in zip(requests, decisions, strict=True):
        accepted = request["destination"] == "local"
        assert decision.allow is accepted
        assert decision.actions == (tuple(ACTIONS) if accepted else ())


def test_undefined_result_never_inherits_a_previous_approval(module_bytes):
    policy = evaluator(module_bytes)
    assert policy.decide(REQUEST).allow is True
    with pytest.raises(PolicyDenied):
        policy.decide(REQUEST | {"operation": "export"})
    assert policy.decide(REQUEST).allow is True


@pytest.mark.parametrize("approval", [
    True,
    {"allow": True},
    {"allow": 1, "reason": "settlement"},
    {"allow": True, "reason": 1},
    APPROVAL | {"restrictions": ["mask"]},
    [True, "settlement", []],
    APPROVAL | {"actions": None},
    APPROVAL | {"actions": "reconcile"},
    APPROVAL | {"actions": ["reconcile"]},
    APPROVAL | {"actions": [{"action": "record"}, {"action": " "}]},
])
def test_malformed_decisions_never_authorize_an_operation(module_bytes, approval):
    with pytest.raises(PolicyDenied):
        evaluator(module_bytes, approval).decide(REQUEST)


@pytest.mark.parametrize("module", [b"", b"invalid", b"\x00asm\x01\x00\x00\x00"])
def test_invalid_or_incomplete_modules_fail_closed(module):
    with pytest.raises(PolicyDenied):
        evaluator(module).decide(REQUEST)


def test_malformed_data_cannot_reuse_approved_data(module_bytes):
    assert evaluator(module_bytes).decide(REQUEST).allow is True
    with pytest.raises(PolicyDenied):
        OpaEvaluator.from_bytes(module_bytes, b"{").decide(REQUEST)


def test_required_actions_must_agree_in_order_and_parameters(module_bytes):
    policy = evaluator(module_bytes)
    policy.require(REQUEST, actions=ACTIONS)
    for actions in [[], ACTIONS[::-1], ACTIONS[:1], [*ACTIONS, ACTIONS[0]]]:
        with pytest.raises(PolicyDenied):
            policy.require(REQUEST, actions=actions)
    with pytest.raises(PolicyDenied):
        policy.require(REQUEST | {"destination": "remote"})


def test_boolean_action_parameter_is_not_an_integer(module_bytes):
    action = {"action": "round", "digits": True}
    policy = evaluator(module_bytes, APPROVAL | {"actions": [action]})
    with pytest.raises(PolicyDenied):
        policy.require(REQUEST, actions=[{"action": "round", "digits": 1}])
