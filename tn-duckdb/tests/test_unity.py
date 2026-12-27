"""The publisher changes the active edition without replacing the SQL connection."""

from dataclasses import replace

import pytest
from duckdb_catalog import BALANCES, ELIGIBILITY, SALES_RULE, peers, sales_rows
from duckdb_queries import eligible_total, revenue
from tn_catalog import CatalogError
from tn_catalog.testing import UnityFixture, example_server
from tn_duckdb import PolicyError


def test_current_sales_policy_on_one_connection():
    with peers() as demo, example_server() as server:
        public = demo.online(server, "public")
        original = [demo.issue(SALES_RULE, sales_rows())]
        demo.publish(server, original)
        first = revenue(public)
        assert first.fetchall() == [("Notebook", "15.00")]
        assert revenue(public).fetchall() == first.fetchall()
        rule = replace(SALES_RULE, public_minimum=3, credit="Revised sales")
        revised = [demo.issue(rule, sales_rows(), edition="v2")]
        demo.publish(server, revised)
        second = revenue(public)
        assert second.fetchall() == []
        report = demo.open(bytes(second), revised, "public").get("report", group="result")
        assert report["minimum"] == 3 and report["credits"] == ["Revised sales"]
        assert "HAVING" not in report["query"] and ">= 3" in report["executed_sql"]
        assert demo.open(bytes(first), original, "public").get("report", group="result")["minimum"] == 2


def test_join_refreshes_the_eligibility_policy_independently():
    with peers() as demo, example_server() as server:
        amounts = [{"account": key, "balance": 24} for key in ("A", "B")]
        flags = [{"account": key, "eligible": True} for key in ("A", "B")]
        balance = demo.issue(replace(BALANCES, public_minimum=2), amounts)
        status = demo.issue(replace(ELIGIBILITY, public_minimum=2), flags)
        demo.publish(server, [balance, status])
        public = demo.online(server, "public")
        assert eligible_total(public).fetchall() == [("48",)]
        changed = demo.issue(replace(ELIGIBILITY, public_minimum=3), flags, edition="v2")
        demo.publish(server, [changed])
        result = eligible_total(public)
        assert result.fetchall() == []
        reply = demo.open(bytes(result), [balance, changed], "public")
        assert len(reply.dataset_bindings) == len(reply.policies) == 2


def test_missing_join_assignment():
    with peers() as demo, UnityFixture() as server:
        demo.publish(server, [demo.issue(BALANCES, [])])
        with pytest.raises(CatalogError):
            eligible_total(demo.online(server, "internal"))


def test_conflicting_sources():
    with peers() as demo, UnityFixture() as server, pytest.raises(PolicyError):
        demo.connect([], "internal", catalog=server, purpose="quickstart")


def test_offline_result_verification_does_not_contact_unity():
    with peers() as demo:
        with UnityFixture() as server:
            sales = [demo.issue(SALES_RULE, sales_rows())]
            demo.publish(server, sales)
            result = revenue(demo.online(server, "internal"))
            paths = list(server.requests)
            assert any("/schemas/" in path for path in paths)
            assert any("/volumes/" in path for path in paths)
        assert demo.open(bytes(result), sales, "internal").get("rows", group="result")
        assert paths == server.requests
