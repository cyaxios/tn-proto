"""Use a disposable schema on a loopback PostgreSQL database."""

from contextlib import contextmanager
import os
from uuid import uuid4

from psycopg import connect, sql
from psycopg.conninfo import conninfo_to_dict
from tn.policy import PolicyDenied
from tn_catalog.testing import example_server
from tn_postgres import Postgres

from editions import Editions, sessions
from groups import checks, grouped_sum, reviewed, samples


@contextmanager
def test_database(dsn):
    host = conninfo_to_dict(dsn).get("host")
    if host not in ("127.0.0.1", "::1"):
        raise ValueError("Use a loopback IP and a disposable test database")
    schema = "tn_demo_" + uuid4().hex
    table = sql.Identifier(schema, "publications")
    db = Postgres(dsn, schema=schema)
    with connect(dsn, hostaddr=host, autocommit=True) as admin:
        db.initialize()

        def count(expected):
            rows = admin.execute(sql.SQL("SELECT count(*) FROM {}").format(table)).fetchone()[0]
            if rows != expected:
                raise ValueError(f"Expected {expected} stored rows, found {rows}")
            return rows

        try:
            yield db, count
        finally:
            admin.execute(sql.SQL("DROP TABLE {}").format(table))
            admin.execute(sql.SQL("DROP SCHEMA {}").format(sql.Identifier(schema)))


def store_local(db, publisher, editions, wire, selection):
    local = editions.catalog.select("samples", "v1", selection.edition_record_id, db.storage_use)
    return db.store(publisher, wire, local)


def retry(db, publisher, server):
    registry = db.catalog(server.url, server.namespace, root=server.root, authority=publisher.did)
    snapshot = registry.resolve(publisher, ["samples"], db.storage_use)
    active = snapshot.tables["samples"]
    snapshot.confirm()
    return db.store(publisher, active.wire, active.selection)


def run(db, count, publisher, reader):
    editions = Editions(publisher)
    wire, compute = samples(editions, storage=[db.storage_use])
    try:
        db.store(publisher, wire, compute)
    except PolicyDenied:
        print("Write refused with calculation permission, rows", count(0))
    else:
        raise RuntimeError("Compute permission allowed storage")

    first = store_local(db, publisher, editions, wire, compute)
    print("Local storage permission, rows", count(1))

    with example_server() as server:
        editions.publish(server, (wire, compute))
        again = retry(db, publisher, server)
        if again != first or first != compute.source_object_id:
            raise ValueError("Unexpected stored object")
        print("Unity retry, rows", count(1))

        con = db.connect(
            reader, url=server.url, namespace=server.namespace, root=server.root,
            authority=publisher.did, purpose="summary", **checks(publisher, reader),
        )
        print("Public total", reviewed(editions, reader, (wire, compute), grouped_sum(con)))


if __name__ == "__main__":
    with test_database(os.environ["TN_TEST_POSTGRES_DSN"]) as (db, count):
        with sessions("duckdb") as pair:
            run(db, count, *pair)
