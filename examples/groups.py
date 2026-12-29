"""Signed rules and grouped sums shared by the DuckDB and PostgreSQL examples."""

from tn import UseContext
from tn_duckdb import Metric, Rule

COMPUTE = UseContext("duckdb", "summary", "compute")
REPORT = UseContext("duckdb", "summary", "report")
REVIEW = UseContext("publisher", "summary", "verify")
ROWS = [{"series": "A", "value": 2}, {"series": "A", "value": 3}, {"series": "B", "value": 4}]


def samples(editions, *, minimum=2, version="v1", storage=()):
    rule = Rule(
        "samples", Metric("samples", ("value",), "total", group="series"),
        {"series": "VARCHAR", "value": "BIGINT"}, "summary", "samples",
        decimals=0, public_minimum=minimum,
    )
    policy = editions.policy("samples", rule.markdown(), "sql.table")
    uses = [COMPUTE, REPORT, REVIEW, *storage]
    return editions.issue("samples", version, policy, "sql.table", ROWS, uses)


def checks(publisher, reader):
    def accept(ctx):
        return ctx.writer == publisher.did and ctx.use_context == COMPUTE

    def release(ctx):
        return (
            ctx.writer == reader.did and ctx.use_context == REPORT
            and ctx.destination == "public" and ctx.object_type == "sql.report"
            and set(ctx.data.groups) == {"result"}
        )

    return dict(audience="public", accept=accept, release=release)


def grouped_sum(con):
    return con.sql("""
        SELECT series, sum(value) AS total
        FROM samples GROUP BY series ORDER BY total DESC
    """)


def reviewed(editions, reader, table, result):
    reply = editions.read(result, reader, [table[1]], use=REVIEW, kind="sql.report", audience="public")
    rows = reply.get("rows", group="result")
    signed = [(r["series"], r["total"]) for r in rows]
    if signed != result.fetchall():
        raise ValueError("Rows differ from the signed reply")
    return signed
