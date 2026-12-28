"""Set TN_TEST_POSTGRES_DSN to a local database where the test role can create a schema.

Run with tn-duckdb/examples on PYTHONPATH. PostgreSQL stores the sealed sales table.
The same SQL runs locally under each signed edition's minimum group size.
"""

from dataclasses import replace
import os

from duckdb_catalog import SALES_RULE, peers, sales_rows
from duckdb_queries import revenue
from tn_catalog.testing import UnityFixture

from postgres_catalog import disposable_schema, publish, reports


def run():
    with disposable_schema(os.environ["TN_TEST_POSTGRES_DSN"]) as (db, _):
        with peers() as demo, UnityFixture() as server:
            connection = reports(db, demo, server)
            for minimum in (2, 3):
                rule = replace(SALES_RULE, public_minimum=minimum)
                table = publish(db, demo, server, rule, sales_rows(), edition=f"min{minimum}")
                report = revenue(connection)
                signed = demo.open(bytes(report), [table], "public")
                rows = signed.get("rows", group="result")
                print("Minimum sales per product", minimum, rows)


if __name__ == "__main__":
    run()
