"""Verify the ordinary DuckDB query, the signed report and the permitted rows."""

from dataclasses import replace
from decimal import Decimal

import pytest
from tn import governed as g
from tn_duckdb import PolicyError, connect
from duckdb_catalog import BALANCES, ELIGIBILITY, SALES_RULE, peers, regular_connection, sales_rows
from duckdb_queries import eligible_total, revenue


@pytest.fixture
def demo():
    with peers() as connected:
        yield connected


@pytest.fixture
def sales(demo):
    return [demo.issue(SALES_RULE, sales_rows())]


def accounts(demo, flags, *, balances=BALANCES, eligibility=ELIGIBILITY):
    ledger = [{"account": "A", "balance": 2400}, {"account": "B", "balance": 1500}]
    status = [{"account": key, "eligible": ok} for key, ok in flags]
    return [demo.issue(balances, ledger), demo.issue(eligibility, status)]


def checked(demo, tables, audience, query):
    result = query(demo.connect(tables, audience))
    message = g.GovernedObject.parse(bytes(result))
    assert set(message.group_names) == {"result", "tn.agents"}
    assert not message.carried
    report = demo.open(bytes(result), tables, audience)
    assert report.governance.allowed_destinations() == {audience}
    assert {p.revision_id for p in report.policies} == {
        contract.revision_id for _, sel in tables for contract in sel.record.contracts
    }
    return result.fetchall(), report.get(group="result")


def test_quickstart_rows(demo, sales):
    with regular_connection() as plain:
        expected = revenue(plain).fetchall()
    assert expected == [("Notebook", Decimal("15.00")), ("Pencil", Decimal("4.50"))]
    rows, signed = checked(demo, sales, "internal", revenue)
    assert [(k, Decimal(v)) for k, v in rows] == expected
    assert [(r["product"], r["revenue"]) for r in signed["rows"]] == rows
    assert signed["report"]["credits"] == ["Quickstart sales"]
    assert signed["report"]["minimum"] is None


def test_report_only_contains_qualifying_groups(demo, sales):
    rows, signed = checked(demo, sales, "public", revenue)
    assert rows == [("Notebook", "15.00")]
    assert signed["rows"] == [{"product": "Notebook", "revenue": "15.00"}]
    assert "Pencil" not in str(signed)
    assert signed["report"]["minimum"] == 2
    assert signed["report"]["measures"] == ["sales.quantity", "sales.price"]
    assert signed["report"]["row_selection"] == ["sales.product"]


def test_changed_policy_changes_report_without_changing_sql(demo, sales):
    prior = revenue(demo.connect(sales, "public"))
    changed = [demo.issue(replace(SALES_RULE, public_minimum=3, credit="Revised sales"),
                          sales_rows(), edition="v2")]
    rows, signed = checked(demo, changed, "public", revenue)
    assert rows == [] and signed["rows"] == []
    assert signed["report"]["credits"] == ["Revised sales"]
    with pytest.raises((ValueError, g.GovernedError)):
        demo.open(bytes(prior), changed, "public")


def test_equal_amounts_count_separately_nulls_do_not(demo):
    row = sales_rows()[0]
    tables = [demo.issue(SALES_RULE, [row, row, dict(row, price=None), dict(row, product="X")])]
    assert revenue(demo.connect(tables, "public")).fetchall() == [("Notebook", "20.00")]


def test_round_half_even_is_a_signed_obligation(demo):
    rows = [dict(sales_rows()[0], quantity=1, price="2.25"), dict(sales_rows()[1], price="0.85")]
    sales = [demo.issue(replace(SALES_RULE, decimals=1), rows)]
    values, signed = checked(demo, sales, "internal", revenue)
    assert values == [("Pencil", "2.6"), ("Notebook", "2.2")]
    assert signed["report"]["decimals"] == 1


@pytest.mark.parametrize("flags,total", [
    ([("A", True), ("B", False)], "2400"), ([("B", True), ("A", True)], "3900"),
    ([("A", None), ("B", True)], "1500"), ([("A", False), ("B", False)], "0"), ([], "0"),
])
def test_signed_eligibility_even_at_zero(demo, flags, total):
    tables = accounts(demo, flags)
    rows, signed = checked(demo, tables[::-1], "internal", eligible_total)
    assert rows == [(total,)] and signed["rows"] == [{"total_cents": total}]
    assert signed["report"]["credits"] == ["Account ledger", "Eligibility register"]
    assert signed["report"]["row_selection"] == ["balances.account", "eligibility.account", "eligibility.eligible"]


def test_both_join_rules_apply(demo):
    tables = accounts(demo, [("A", True), ("B", True)],
                      balances=replace(BALANCES, public_minimum=2),
                      eligibility=replace(ELIGIBILITY, public_minimum=3))
    rows, signed = checked(demo, tables, "public", eligible_total)
    assert rows == [] and signed["report"]["minimum"] == 3


def test_eligibility_can_restrict_a_public_sum(demo):
    tables = accounts(demo, [("A", True)], balances=replace(BALANCES, public_minimum=2))
    with pytest.raises(PolicyError):
        eligible_total(demo.connect(tables, "public"))
    with pytest.raises(PolicyError):
        eligible_total(demo.connect(tables[:1], "internal"))


def test_join_fanout_is_refused(demo):
    tables = accounts(demo, [("A", True), ("A", False)])
    with pytest.raises(PolicyError, match="unique"):
        eligible_total(demo.connect(tables, "internal"))


@pytest.mark.parametrize("sql", [
    "SELECT * FROM sales", "SELECT product FROM sales", "SELECT 1; SELECT 2",
    "SELECT * FROM read_csv('sales.csv')", "SELECT * FROM duckdb_tables()",
    "CREATE VIEW v AS SELECT * FROM sales", "COPY sales TO 'results.csv'",
    "SELECT product, sum(quantity*price) AS revenue FROM sales WHERE quantity>1 GROUP BY product",
    "SELECT product, sum(price) AS revenue FROM sales GROUP BY product ORDER BY revenue DESC",
])
def test_unsupported_statements_never_reach_execution(demo, sales, sql):
    with pytest.raises(PolicyError):
        demo.connect(sales, "internal").sql(sql)


def test_authentication_before_open_and_decision_before_results(demo, sales):
    with pytest.raises(g.UseDenied):
        revenue(connect(demo.analyst, sales, audience="internal", accept=lambda _: False,
                        release=lambda _: pytest.fail("not admitted")))
    with pytest.raises(g.UseDenied):
        revenue(connect(demo.analyst, sales, audience="internal", accept=lambda _: True, release=lambda _: False))
    with pytest.raises(PolicyError):
        revenue(demo.connect(sales, "unknown"))


def test_wrong_edition_and_tampering(demo, sales):
    other, _ = demo.issue(SALES_RULE, sales_rows()[:1], edition="other")
    with pytest.raises((ValueError, g.GovernedError)):
        revenue(demo.connect([(other, sales[0][1])], "public"))
    wire = bytes(revenue(demo.connect(sales, "internal")))
    with pytest.raises(g.UseDenied):
        demo.open(wire, sales, "public")
    with pytest.raises((ValueError, g.GovernedError)):
        demo.open(wire[:len(wire)//2] + b"!" + wire[len(wire)//2+1:], sales, "internal")


@pytest.mark.parametrize("bad", [5.0, "1.001", "NaN", "5e5", True])
def test_decimal_ingestion_rejects_lossy_values(demo, bad):
    tables = [demo.issue(SALES_RULE, [dict(sales_rows()[0], price=bad)])]
    with pytest.raises(PolicyError):
        revenue(demo.connect(tables, "internal"))


def test_issued_and_executed_sql_are_distinct_and_reproducible(demo, sales):
    _, signed = checked(demo, sales, "public", revenue)
    report = signed["report"]
    assert "HAVING" not in report["query"]
    assert 'HAVING count("quantity" * "price") >= 2' in report["executed_sql"]
    assert report["executed_sql"].endswith('DESC, "product"')
    assert report["rounding"] == "half_even"
    from quickstart import verify_sales

    full = revenue(demo.connect(sales, "public"))
    verify_sales(demo.open(bytes(full), sales, "public"), full, "public")


def test_ties_have_a_deterministic_secondary_key(demo):
    item = sales_rows()[0]
    tables = [demo.issue(SALES_RULE, [item, dict(item, product="Apple")])]
    assert revenue(demo.connect(tables, "internal")).fetchall() == [
        ("Apple", "10.00"), ("Notebook", "10.00"),
    ]


def test_null_group_key_is_refused(demo):
    tables = [demo.issue(SALES_RULE, [dict(sales_rows()[0], product=None)])]
    with pytest.raises(PolicyError, match="cannot be null"):
        revenue(demo.connect(tables, "internal"))


def test_engine_failure_does_not_publish(demo, sales, monkeypatch):
    import duckdb
    from tn_duckdb import engine

    def fail(*_):
        raise duckdb.OutOfRangeException("quantity overflow")

    monkeypatch.setattr(engine, "_load", fail)
    con = connect(demo.analyst, sales, audience="internal", accept=lambda _: True,
                  release=lambda _: pytest.fail("no report expected"))
    with pytest.raises(PolicyError, match="could not evaluate"):
        revenue(con)


def test_changed_purpose_and_conflicting_contracts(demo):
    tables = [demo.issue(replace(SALES_RULE, purpose="other"), sales_rows())]
    with pytest.raises(PolicyError, match="purpose"):
        revenue(demo.connect(tables, "internal"))
    mixed = accounts(demo, [("A", True)], eligibility=replace(ELIGIBILITY, decimals=1))
    with pytest.raises(PolicyError, match="conflicting"):
        eligible_total(demo.connect(mixed, "internal"))


@pytest.mark.parametrize("keys", [("A", "A"), ("A", None)])
def test_invalid_balance_keys_prevent_ambiguous_matches(demo, keys):
    ledger = [{"account": key, "balance": 30} for key in keys]
    inputs = [demo.issue(BALANCES, ledger), demo.issue(ELIGIBILITY, [{"account": "A", "eligible": True}])]
    with pytest.raises(PolicyError, match="key"):
        eligible_total(demo.connect(inputs, "internal"))


def test_unexpected_engine_version_is_refused(demo, sales, monkeypatch):
    import duckdb

    monkeypatch.setattr(duckdb, "__version__", "other")
    with pytest.raises(PolicyError, match="DuckDB 1.5.4"):
        revenue(demo.connect(sales, "internal"))
