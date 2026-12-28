"""Storage needs its own signed use, independent of calculating a report."""

from dataclasses import replace

import pytest

from duckdb_catalog import SALES_RULE, peers, sales_rows
from postgres_catalog import disposable_schema
from tn import governed as g
from tn.policy import OpaEvaluator, PolicyDenied
from tn_duckdb import Rule
from tn_postgres import Postgres, access
from tn_postgres.endpoint import Endpoint

LOCAL = "host=127.0.0.1 dbname=reports user=analyst"
SUPABASE = "host=db.project.supabase.co dbname=postgres user=publisher sslrootcert=root.pem"


@pytest.mark.parametrize("suffix", [
    " sslmode=disable", " sslmode=require", " sslmode=prefer", " sslmode=verify-ca",
    " hostaddr=127.0.0.1", " service=other", " port=5432,5433", " host=127.0.0.1,remote",
    " host=.example.org", " host=a..b", " host=foo-.example", " host=127.0.0.999",
    " port=0", " options=malicious", " dbname=reports/other",
])
def test_unsafe_remote_settings_are_rejected(suffix):
    with pytest.raises(ValueError):
        Postgres(SUPABASE + suffix)


@pytest.mark.parametrize("schema", ["public", "pg_temp", 'foo";drop', "a" * 64])
def test_private_schema_required(schema):
    with pytest.raises(ValueError):
        Postgres(LOCAL, schema=schema)


@pytest.mark.parametrize("ca", ["", " sslrootcert=''", " sslrootcert='  '"])
def test_remote_ca_must_be_explicit(monkeypatch, ca):
    monkeypatch.setenv("PGSSLROOTCERT", "other.pem")
    with pytest.raises(ValueError, match="sslrootcert"):
        Postgres("host=db.project.supabase.co dbname=postgres user=publisher" + ca)


@pytest.mark.parametrize("name", ["PGHOSTADDR", "PGSERVICE"])
def test_no_remote_routing_overrides_even_after_configuration(monkeypatch, name):
    endpoint = Endpoint(SUPABASE, "tn_private")
    monkeypatch.setenv(name, "127.0.0.1" if name == "PGHOSTADDR" else "alternate")
    monkeypatch.setattr("psycopg.connect", lambda **kwargs: pytest.fail("Unapproved socket"))
    with pytest.raises(ValueError, match=name):
        endpoint.open()


def test_supabase_direct_connection_uses_verified_tls(monkeypatch):
    monkeypatch.delenv("PGSERVICE", raising=False)
    monkeypatch.delenv("PGHOSTADDR", raising=False)
    seen = {}
    monkeypatch.setattr("psycopg.connect", lambda **kwargs: seen.update(kwargs))
    endpoint = Endpoint(SUPABASE, "tn_private")
    endpoint.open()
    assert seen["sslmode"] == "verify-full" and seen["sslrootcert"] == "root.pem"
    assert seen["gssencmode"] == "disable"
    assert seen["host"] == "db.project.supabase.co" and "hostaddr" not in seen
    expected = "postgresql://db.project.supabase.co:5432/postgres/tn_private/publications"
    assert endpoint.destination == expected
    with pytest.raises(ValueError, match="loopback"), disposable_schema(SUPABASE):
        pass


@pytest.fixture
def local(monkeypatch):
    def forbidden(self):
        pytest.fail("PostgreSQL connection attempted before authorization")

    monkeypatch.setattr(Endpoint, "open", forbidden)
    with peers() as demo:
        yield demo, Postgres(LOCAL)


def signed_table(demo, db):
    wire, original = demo.issue(SALES_RULE, sales_rows(), storage_uses=[db.storage_use])
    selection = demo.catalog.select("sales", "v1", original.edition_record_id, db.storage_use)
    return wire, selection


def test_compute_grant_does_not_authorize_storage(local):
    demo, db = local
    wire, selection = demo.issue(SALES_RULE, sales_rows())
    with pytest.raises(PolicyDenied):
        db.store(demo.publisher, wire, selection)


def test_storage_is_bound_to_the_signed_destination_and_publisher(local):
    demo, db = local
    wire, selection = signed_table(demo, db)
    for other in (Postgres(SUPABASE), Postgres(LOCAL, schema="other")):
        with pytest.raises(PolicyDenied):
            other.store(demo.publisher, wire, selection)
    with pytest.raises(PolicyDenied):
        db.store(demo.analyst, wire, selection)


def test_invalid_bytes_or_wrong_source_never_reach_storage(local):
    demo, db = local
    wire, selection = signed_table(demo, db)
    other, _ = demo.issue(SALES_RULE, [], edition="other")
    for bad in (wire[:-1], other, b"plaintext"):
        with pytest.raises((g.GovernedError, ValueError)):
            db.store(demo.publisher, bad, selection)
    with pytest.raises(PolicyDenied):
        db.store(demo.publisher, wire, {})


def test_unapproved_signed_terms_prevent_storage(local, monkeypatch):
    demo, db = local
    markdown = Rule.markdown
    with monkeypatch.context() as patch:
        patch.setattr(Rule, "markdown", lambda r: markdown(r).replace("half to even", "up"))
        wire, selection = signed_table(demo, db)
    with pytest.raises(PolicyDenied):
        db.store(demo.publisher, wire, selection)


def test_storage_requires_exact_actions_and_pinned_wasm(local, monkeypatch):
    demo, db = local
    wire, selection = signed_table(demo, db)
    decide = OpaEvaluator.decide

    def incomplete(self, request):
        decision = decide(self, request)
        assert decision.allow and "Notebook" not in str(request)
        return replace(decision, actions=decision.actions[:1])

    monkeypatch.setattr(OpaEvaluator, "decide", incomplete)
    with pytest.raises(PolicyDenied, match="required actions"):
        db.store(demo.publisher, wire, selection)
    monkeypatch.setattr(access, "RULES_SHA256", "0" * 64)
    with pytest.raises(PolicyDenied, match="digest"):
        db.store(demo.publisher, wire, selection)
