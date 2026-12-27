"""Compare the same SQL on ordinary DuckDB and signed TN editions."""

from dataclasses import replace
from decimal import Decimal

from tn_catalog.testing import example_server

from duckdb_catalog import BALANCES, ELIGIBILITY, SALES_RULE, peers, regular_connection, sales_rows
from duckdb_queries import eligible_total, revenue


def verify_sales(opened, result, audience, rule=SALES_RULE):
    report = opened.get("report", group="result")
    rows = opened.get("rows", group="result")
    signed = [(r["product"], r["revenue"]) for r in rows]
    if signed != result.fetchall():
        raise ValueError("Signed rows differ from the returned result")
    # Recompute from the publisher's CSV with trusted SQL, never incoming SQL text.
    minimum = rule.public_minimum if audience == "public" else None
    having = "HAVING count(quantity * price) >= ?" if minimum is not None else ""
    with regular_connection() as plain:
        expected = plain.execute(f"""
            SELECT product, sum(quantity * price) AS revenue FROM sales
            GROUP BY product {having} ORDER BY revenue DESC, product
        """, [minimum] if minimum is not None else []).fetchall()
    if report["minimum"] != minimum or [(k, Decimal(v)) for k, v in signed] != expected:
        raise ValueError("Sales totals differ from the publisher's calculation")
    print(audience, rows, report["credits"])


def sales_reports(demo, server):
    sales = [demo.issue(SALES_RULE, sales_rows())]
    demo.publish(server, sales)
    internal = demo.online(server, "internal")
    public = demo.online(server, "public")
    for audience, connection in [("internal", internal), ("public", public)]:
        result = revenue(connection)
        verify_sales(demo.open(bytes(result), sales, audience), result, audience)

    updated = replace(SALES_RULE, public_minimum=3, credit="Revised sales")
    sales = [demo.issue(updated, sales_rows(), edition="v2")]
    demo.publish(server, sales)
    result = revenue(public)
    verify_sales(demo.open(bytes(result), sales, "public"), result, "public", updated)


def run():
    with regular_connection() as plain:
        original = revenue(plain).fetchall()
        print("DuckDB", original)
    with peers() as demo, example_server() as server:
        sales_reports(demo, server)
        tables = [
            demo.issue(BALANCES, [{"account": "A", "balance": 2400}, {"account": "B", "balance": 1500}]),
            demo.issue(ELIGIBILITY, [{"account": "B", "eligible": False}, {"account": "A", "eligible": True}]),
        ]
        demo.publish(server, tables)
        result = eligible_total(demo.online(server, "internal"))
        reply = demo.open(bytes(result), tables, "internal")
        rows = reply.get("rows", group="result")
        selection = reply.get("report", group="result")["row_selection"]
        if rows != [{"total_cents": "2400"}] or result.fetchall() != [("2400",)]:
            raise ValueError("Expected only the eligible account balance")
        if selection != ["balances.account", "eligibility.account", "eligibility.eligible"]:
            raise ValueError("Expected both account keys and the eligibility flag")
        print("Eligible balances", rows)
        print("Row selection", selection)


if __name__ == "__main__":
    run()
