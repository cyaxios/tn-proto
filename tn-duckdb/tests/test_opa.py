"""DuckDB authorizes the signed inputs before any row reaches the query engine."""

from dataclasses import replace
import json
import subprocess

import pytest
from duckdb_catalog import BALANCES, ELIGIBILITY, SALES_RULE, peers, sales_rows
from duckdb_queries import eligible_total, revenue
from tn.policy import OpaEvaluator, PolicyDenied
from tn_duckdb import PolicyError, Rule, connection, opa


@pytest.fixture
def demo():
    with peers() as pair:
        yield pair


def forbid_calculation(*_):
    pytest.fail("DuckDB received unapproved inputs")


def test_offline_evaluation_checks_only_metadata(demo, monkeypatch):
    tables = [demo.issue(SALES_RULE, sales_rows())]
    observed = []
    decide = OpaEvaluator.decide

    def observe(self, request):
        decision = decide(self, request)
        observed.append((request, decision))
        return decision

    monkeypatch.setattr(OpaEvaluator, "decide", observe)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: pytest.fail("Unexpected subprocess"))
    for name in ("PATH", "TN_OPA", "TN_POLARS_OPA"):
        monkeypatch.setenv(name, "")
    assert revenue(demo.connect(tables, "public")).fetchall() == [("Notebook", "15.00")]
    (request, decision), = observed
    assert request["columns"] == ["price", "product", "quantity"]
    assert request["revision"] == tables[0][1].record.contracts[0].revision_id
    assert "Notebook" not in json.dumps(request) and "Pencil" not in json.dumps(request)
    assert decision.actions == (
        {"action": "minimum_count", "rows": 2},
        {"action": "round_half_even", "decimals": 2},
        {"action": "credit", "source": SALES_RULE.credit},
    )
    evaluator = opa.load_rules()
    for change in [
        {"operation": "export"}, {"purpose": "other"}, {"dataset": "elsewhere"},
        {"destination": "unlisted"}, {"destinations": ["internal"]}, {"revision": "stale"},
        {"metric": request["metric"] | {"output": "total"}}, {"columns": ["quantity"]},
    ]:
        assert not evaluator.decide(request | change).allow


@pytest.mark.parametrize("failure", ["deny", "error", "missing", "extra", "threshold", "type", "key"])
def test_eligibility_must_authorize_every_action_before_loading_rows(demo, monkeypatch, failure):
    amounts = demo.issue(replace(BALANCES, public_minimum=2), [{"account": "A", "balance": 123}])
    status = demo.issue(replace(ELIGIBILITY, public_minimum=3), [{"account": "A", "eligible": True}])
    seen = []
    decide = OpaEvaluator.decide

    def change(self, request):
        seen.append(request["dataset"])
        decision = decide(self, request)
        if request["dataset"] != "eligibility":
            return decision
        if failure == "error":
            raise PolicyDenied("evaluation failed")
        if failure == "deny":
            return replace(decision, allow=False)
        actions = list(decision.actions)
        if failure == "missing":
            actions.pop()
        elif failure == "extra":
            actions.append({"action": "notify"})
        elif failure == "threshold":
            actions[1]["rows"] = 2
        elif failure == "type":
            actions[2]["decimals"] = False
        elif failure == "key":
            actions[0]["field"] = "eligible"
        return replace(decision, actions=tuple(actions))

    monkeypatch.setattr(OpaEvaluator, "decide", change)
    monkeypatch.setattr(connection, "calculate", forbid_calculation)
    with pytest.raises(PolicyError, match="refused"):
        eligible_total(demo.connect([status, amounts], "public"))
    assert seen == ["balances", "eligibility"]


def test_different_signed_obligation_with_the_same_metric_is_refused(demo, monkeypatch):
    markdown = Rule.markdown
    monkeypatch.setattr(Rule, "markdown", lambda rule: markdown(rule).replace("half to even", "down"))
    tables = [demo.issue(SALES_RULE, sales_rows())]
    monkeypatch.setattr(connection, "calculate", forbid_calculation)
    with pytest.raises(PolicyError, match="refused"):
        revenue(demo.connect(tables, "internal"))


def test_untrusted_evaluator_prevents_opening_the_connection(demo, monkeypatch):
    tables = [demo.issue(SALES_RULE, sales_rows())]
    monkeypatch.setattr(opa, "RULES_SHA256", "0" * 64)
    with pytest.raises(PolicyError, match="cannot load"):
        demo.connect(tables, "internal")
