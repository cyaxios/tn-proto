"""A live PostgreSQL test schema holds the sealed sources selected through Unity."""

from dataclasses import replace
import os
import secrets

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.errors import InsufficientPrivilege

from duckdb_catalog import BALANCES, ELIGIBILITY, SALES_RULE, peers, sales_rows
from duckdb_queries import eligible_total, revenue
from postgres_catalog import disposable_schema, publish, reports
from tn.policy import OpaEvaluator
from tn_catalog import CatalogError
from tn_catalog.testing import UnityFixture
from tn_duckdb import PolicyError
from tn_postgres import Postgres
from tn_postgres.endpoint import Endpoint


@pytest.fixture
def database():
    dsn = os.environ.get("TN_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("Set TN_TEST_POSTGRES_DSN to a disposable loopback PostgreSQL database")
    with disposable_schema(dsn) as local:
        yield local


@pytest.fixture
def setup(database):
    db, schema = database
    with peers() as demo, UnityFixture() as server:
        yield db, demo, server, sql.Identifier(schema, "publications")


def test_signed_publication_is_idempotent_and_reports_refresh(setup):
    db, demo, server, table = setup
    conn = reports(db, demo, server)
    first = publish(db, demo, server, SALES_RULE, sales_rows())
    wire, selection = first
    storage = demo.catalog.select("sales", "v1", selection.edition_record_id, db.storage_use)
    assert db.store(demo.publisher, wire, storage) == selection.source_object_id
    with db._endpoint.open() as pg:
        query = sql.SQL("SELECT object_id, wire FROM {}").format(table)
        assert pg.execute(query).fetchall() == [(selection.source_object_id, wire)]
        assert b"Notebook" not in wire and b"Quickstart sales" not in wire
    server.sources.clear()
    result = revenue(conn)
    assert result.fetchall() == [("Notebook", "15.00")]
    assert demo.open(bytes(result), [first], "public").get("report", group="result")["minimum"] == 2
    rule = replace(SALES_RULE, public_minimum=3, credit="Revised sales")
    second = publish(db, demo, server, rule, sales_rows(), edition="v2")
    result = revenue(conn)
    assert result.fetchall() == []
    report = demo.open(bytes(result), [second], "public").get("report", group="result")
    assert report["minimum"] == 3 and report["credits"] == ["Revised sales"]


def test_conflicting_or_absent_bytes_withhold_the_report(setup):
    db, demo, server, table = setup
    wire, selection = publish(db, demo, server, SALES_RULE, sales_rows())
    other, _ = demo.issue(SALES_RULE, [], edition="other")
    with db._endpoint.open() as pg:
        pg.execute(sql.SQL("UPDATE {} SET wire = %s").format(table), (other,))
    storage = demo.catalog.select("sales", "v1", selection.edition_record_id, db.storage_use)
    with pytest.raises(CatalogError, match="differs"):
        db.store(demo.publisher, wire, storage)
    with pytest.raises(CatalogError, match="wrong signed source"):
        revenue(reports(db, demo, server))
    with db._endpoint.open() as pg:
        pg.execute(sql.SQL("DELETE FROM {}").format(table))
    with pytest.raises(CatalogError, match="Missing"):
        revenue(reports(db, demo, server))


def test_eligibility_contributes_and_unapproved_query_is_refused(setup):
    db, demo, server, _ = setup
    balances = publish(db, demo, server, BALANCES, [{"account": "A", "balance": 120}])
    flags = publish(db, demo, server, ELIGIBILITY, [{"account": "A", "eligible": True}])
    conn = reports(db, demo, server, audience="internal")
    result = eligible_total(conn)
    payload = demo.open(bytes(result), [balances, flags], "internal")
    assert len(payload.dataset_bindings) == 2 and result.fetchall() == [("120",)]
    with pytest.raises(PolicyError):
        conn.sql("SELECT * FROM balances")
    with pytest.raises(PolicyError):
        eligible_total(reports(db, demo, server, audience="public"))


def test_catalog_denial_precedes_postgres_lookup(setup, monkeypatch):
    db, demo, server, _ = setup
    publish(db, demo, server, SALES_RULE, sales_rows())
    decide = OpaEvaluator.decide

    def refuse(self, request):
        decision = decide(self, request)
        if request.get("operation") == "resolve_source":
            return replace(decision, allow=False)
        return decision

    with monkeypatch.context() as patch:
        patch.setattr(OpaEvaluator, "decide", refuse)
        patch.setattr(Endpoint, "open", lambda self: pytest.fail("Unapproved PostgreSQL lookup"))
        with pytest.raises(CatalogError, match="refused"):
            revenue(reports(db, demo, server))


@pytest.fixture
def roles(database):
    owner, schema = database
    table = sql.Identifier(schema, "publications")
    dsn = os.environ["TN_TEST_POSTGRES_DSN"]
    accounts = []
    names = []
    with owner._endpoint.open() as pg:
        for suffix in ("publisher", "reader"):
            user = f"{schema}_{suffix}"
            role = sql.Identifier(user)
            password = secrets.token_urlsafe(32)
            pg.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(role, sql.Literal(password)))
            pg.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(sql.Identifier(schema), role))
            pg.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(table, role))
            if suffix == "publisher":
                pg.execute(sql.SQL("GRANT INSERT ON TABLE {} TO {}").format(table, role))
            accounts.append(Postgres(make_conninfo(dsn, user=user, password=password), schema=schema))
            names.append(role)
    try:
        yield accounts
    finally:
        with owner._endpoint.open() as pg:
            for role in names:
                pg.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM {}").format(table, role))
                pg.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM {}").format(sql.Identifier(schema), role))
                pg.execute(sql.SQL("DROP ROLE {}").format(role))


def test_restricted_database_roles_keep_publications_immutable(setup, roles):
    _, demo, server, table = setup
    publisher, reader = roles
    wire, selection = publish(publisher, demo, server, SALES_RULE, sales_rows())
    storage = demo.catalog.select("sales", "v1", selection.edition_record_id, publisher.storage_use)
    assert publisher.store(demo.publisher, wire, storage) == selection.source_object_id
    with pytest.raises(InsufficientPrivilege):
        reader.store(demo.publisher, wire, storage)
    for db in roles:
        for statement in ("UPDATE {} SET wire = wire", "DELETE FROM {}", "TRUNCATE {}"):
            with pytest.raises(InsufficientPrivilege), db._endpoint.open() as pg:
                pg.execute(sql.SQL(statement).format(table))
    assert revenue(reports(reader, demo, server)).fetchall() == [("Notebook", "15.00")]
