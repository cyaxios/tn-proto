"""A disposable PostgreSQL schema for the signed sales and eligibility examples."""

from contextlib import contextmanager
from uuid import uuid4

from psycopg import connect, sql
from psycopg.conninfo import conninfo_to_dict

from duckdb_catalog import PURPOSE, RELEASE, USE
from tn_postgres import Postgres


@contextmanager
def disposable_schema(dsn):
    """Run against a loopback test database and remove only the schema we created."""
    host = conninfo_to_dict(dsn).get("host")
    if host not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("The example requires a loopback PostgreSQL test database")
    schema = "tn_demo_" + uuid4().hex
    db = Postgres(dsn, schema=schema)
    db.initialize()
    try:
        yield db, schema
    finally:
        with connect(dsn, hostaddr="::1" if host == "::1" else "127.0.0.1") as connection:
            table = sql.Identifier(schema, "publications")
            connection.execute(sql.SQL("DROP TABLE {}").format(table))
            connection.execute(sql.SQL("DROP SCHEMA {}").format(sql.Identifier(schema)))


def publish(db, demo, server, rule, rows, edition="v1"):
    """Unity selects an edition. PostgreSQL holds the sealed source named by that edition."""
    wire, selection = demo.issue(rule, rows, edition=edition, storage_uses=[db.storage_use])
    storage = demo.catalog.select(rule.table, edition, selection.edition_record_id, db.storage_use)
    db.store(demo.publisher, wire, storage)
    demo.publish(server, [(wire, selection)])
    return wire, selection


def reports(db, demo, server, audience="public"):
    return db.connect(
        demo.analyst, url=server.url, namespace=server.namespace, root=server.root,
        authority=demo.publisher.did, purpose=PURPOSE, audience=audience,
        accept=lambda ctx: ctx.writer == demo.publisher.did and ctx.use_context == USE,
        release=lambda ctx: ctx.writer == demo.analyst.did and ctx.use_context == RELEASE
        and ctx.destination == audience and ctx.object_type == "sql.report",
    )
