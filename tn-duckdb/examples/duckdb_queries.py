"""DuckDB Quickstart after loading sales.csv as sales.

Source https://duckdb.org/docs/current/quickstart
"""


def revenue(con):
    return con.sql("""
        SELECT product, sum(quantity * price) AS revenue
        FROM sales
        GROUP BY product
        ORDER BY revenue DESC
    """)


def eligible_total(con):
    return con.sql("""
        SELECT coalesce(sum(balance), 0) AS total_cents
        FROM balances JOIN eligibility USING (account)
        WHERE eligible
    """)
