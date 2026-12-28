# PostgreSQL and Supabase

A sales report groups purchases by product. PostgreSQL holds each signed sales table as a sealed TN message. Unity Catalog names the active table and policy. TN verifies the signed selection, reads the message by ID and runs the approved aggregate in local DuckDB. PostgreSQL sees the object ID and the sealed message. The sales rows and report SQL stay local.

## Database connection

Use a direct PostgreSQL connection for PostgreSQL or Supabase. In the Supabase project connection settings, select the direct database host and install the project's CA certificate. Set `TN_POSTGRES_DSN` in your secret store with a database user, host, database name, credentials and `sslrootcert`. A typical host is `db.<project-ref>.supabase.co`. Remote connections require an explicit `sslrootcert` and use `sslmode=verify-full`. Leave `PGHOSTADDR` and `PGSERVICE` unset so the signed host determines the connection.

```python
import os
from tn_postgres import Postgres

db = Postgres(os.environ["TN_POSTGRES_DSN"], schema="tn_private")
```

Call `db.initialize()` once as the database owner to create a new private schema and its `publications` table. Keep the schema outside exposed API schemas. Grant the publisher schema usage and table insert and select. Give readers schema usage and table select. Each role can connect with its own credentials.

## Signed publications

Include `db.storage_use` in the edition's eligible uses when the publisher signs the edition. That grant names the database host, port, database, schema and table. Select that use before saving the signed sales message.

```python
storage = catalog.select("sales", edition, record.id, db.storage_use)
db.store(publisher, wire, storage)
```

The publisher signs both the source and the edition. TN checks the grant and table contract before connecting. The database transaction reads back the inserted bytes. Retrying with the same bytes succeeds. A different message under that ID aborts the transaction.

## Sales report

Use the same admission and release checks as the [DuckDB sales example](../tn-duckdb/examples/duckdb_catalog.py). Each query resolves the active Unity assignment and enforces the current aggregate rules.

```python
reports = db.connect(
    analyst, url=unity_url, namespace=namespace, root=volume_root,
    authority=publisher_did, purpose="quickstart", audience="public",
    accept=accept, release=release,
)
report = reports.sql("""
    SELECT product, sum(quantity * price) AS revenue
    FROM sales GROUP BY product ORDER BY revenue DESC
""")
```

Use `bytes(report)` to deliver the signed report. Use `report.fetchall()` for an approved plaintext display.

## Local example

Set `TN_TEST_POSTGRES_DSN` to a loopback PostgreSQL database with permission to create a schema. From the release root, add `tn-duckdb/examples` to `PYTHONPATH` and run `python tn-postgres/examples/quickstart.py`. The temporary schema holds the sealed sales messages. The example raises the public minimum from two sales to three. Notebook has two sales, so it appears in the first report and disappears from the second.
