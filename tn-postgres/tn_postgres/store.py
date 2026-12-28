"""Store signed TN objects in PostgreSQL. Evaluate approved aggregates locally."""

from psycopg import sql

from tn import governed as g
from tn_catalog import CatalogError, UnityCatalog
from tn_catalog.unity import digest
import tn_duckdb

from .access import authorize
from .endpoint import Endpoint

_MAX_BYTES = 256 * 1024 * 1024


class Postgres:
    """A private PostgreSQL schema, including a direct Supabase database connection."""

    def __init__(self, dsn: str, *, schema="tn_private"):
        self._endpoint = Endpoint(dsn, schema)
        self._schema = sql.Identifier(schema)
        self._table = sql.Identifier(schema, "publications")

    @property
    def storage_use(self) -> g.UseContext:
        """Include this use in the signed edition to authorize storage here."""
        return g.UseContext("postgres", self._endpoint.destination, "store_sealed")

    def initialize(self):
        """Provision a new schema. Existing schemas are never modified."""
        with self._endpoint.open() as db:
            db.execute(sql.SQL("CREATE SCHEMA {}").format(self._schema))
            db.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(self._schema))
            db.execute(sql.SQL("""
                CREATE TABLE {} (
                    object_id text PRIMARY KEY,
                    wire bytea NOT NULL CHECK (octet_length(wire) BETWEEN 1 AND {})
                )
            """).format(self._table, sql.Literal(_MAX_BYTES)))
            db.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(self._table))

    def _select(self, db, identity):
        query = sql.SQL("""
            SELECT wire FROM {} WHERE object_id = %s AND octet_length(wire) BETWEEN 1 AND %s
        """).format(self._table)
        row = db.execute(query, (identity, _MAX_BYTES), binary=True).fetchone()
        if row is None or not isinstance(row[0], bytes):
            raise CatalogError("Missing or oversized signed PostgreSQL publication")
        return row[0]

    def store(self, publisher, wire: bytes, selection: g.DatasetSelection) -> str:
        """Store the publisher's sealed bytes under the verified TN object ID."""
        if type(wire) is not bytes or not 0 < len(wire) <= _MAX_BYTES:
            raise ValueError("Expected sealed TN bytes within the publication limit")
        identity = authorize(publisher, wire, selection, self._endpoint.destination)
        insert = sql.SQL("""
            INSERT INTO {} (object_id, wire) VALUES (%s, %s) ON CONFLICT (object_id) DO NOTHING
        """).format(self._table)
        with self._endpoint.open() as db:
            db.execute(insert, (identity, wire))
            if self._select(db, identity) != wire:
                raise CatalogError("Stored publication differs from signed bytes")
        return identity

    def _read(self, identity):
        digest(identity)
        with self._endpoint.open() as db:
            return self._select(db, identity)

    def catalog(self, url, namespace, *, root, authority, token=None):
        """Resolve the active signed edition before requesting its object ID."""
        return UnityCatalog(url, namespace, root=root, authority=authority, token=token,
                            source=self._read)

    def connect(self, session, *, url, namespace, root, authority, purpose, audience, accept,
                release, token=None) -> tn_duckdb.Connection:
        """Recheck Unity and apply the local aggregate contract for every query."""
        catalog = self.catalog(url, namespace, root=root, authority=authority, token=token)
        return tn_duckdb.connect(session, catalog=catalog, purpose=purpose, audience=audience,
                                 accept=accept, release=release)
