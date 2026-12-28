"""Transactional SQLite outbox for signed TN requests and receipts."""

import json
import math
import re
import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .governed import (
    AdmissionContext, GovernedObject, ReleaseContext, Session, UseContext, UseDenied,
)
from .policy import PolicyGate


def _column(name: str) -> str:
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", name) or name in {"source_id", "result_id", "result_wire"}:
        raise ValueError("Invalid effects column")
    return f'"{name}"'


@dataclass(frozen=True)
class Receipt:
    """Publication settings for the mapped row."""

    object_type: str
    destination: str
    use: UseContext
    decide: Callable[[ReleaseContext], bool]


class Outbox:
    """Apply a signed request once per business key in a dedicated SQLite database."""

    def __init__(
        self, path: Path, session: Session, *, gate: PolicyGate,
        admit: Callable[[AdmissionContext], bool], key: str, columns: dict[str, str],
        receipt: Receipt,
    ):
        if key not in columns or len(set(columns.values())) != len(columns):
            raise ValueError("Expected a key and unique destination columns")
        self._receipt = receipt
        self._columns = dict(columns)
        self._key = key
        self._key_column = _column(columns[key])
        self._names = ", ".join(_column(name) for name in columns.values())
        self._gate = gate
        self._admit = admit
        self._session = session
        self.connection = sqlite3.connect(path, isolation_level=None)
        try:
            self._open_tables()
        except BaseException:
            self.connection.close()
            raise

    def _schema(self) -> dict[str, str]:
        fields = ", ".join(
            f"{_column(column)} TEXT PRIMARY KEY NOT NULL" if field == self._key
            else f"{_column(column)} BLOB NOT NULL"
            for field, column in self._columns.items()
        )
        return {
            "route": "CREATE TABLE route (configuration TEXT NOT NULL)",
            "inbox": "CREATE TABLE inbox (source_id TEXT PRIMARY KEY NOT NULL, wire BLOB NOT NULL)",
            "effects": (
                f"CREATE TABLE effects ({fields}, "
                "source_id TEXT UNIQUE NOT NULL REFERENCES inbox(source_id), "
                "result_id TEXT UNIQUE NOT NULL, result_wire BLOB NOT NULL)"
            ),
            "outbox": (
                "CREATE TABLE outbox (result_id TEXT PRIMARY KEY NOT NULL REFERENCES effects(result_id), "
                "wire BLOB NOT NULL, sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0, 1)))"
            ),
        }

    def _route(self) -> str:
        receipt = self._receipt
        return json.dumps([
            self._gate.destination, self._key, self._columns,
            self._gate.use.application, self._gate.use.purpose, self._gate.use.operation,
            receipt.object_type, receipt.destination,
            receipt.use.application, receipt.use.purpose, receipt.use.operation,
        ], sort_keys=True)

    def _open_tables(self) -> None:
        db = self.connection
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE")
        with db:
            expected = self._schema()
            existing = dict(db.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*'"
            ))
            if not existing:
                for statement in expected.values():
                    db.execute(statement)
                db.execute("INSERT INTO route VALUES (?)", (self._route(),))
            elif existing != expected:
                raise ValueError("SQLite schema differs from the configured ledger")
            elif db.execute("SELECT configuration FROM route").fetchall() != [(self._route(),)]:
                raise ValueError("SQLite ledger belongs to a different route")

    def _accept(self, context: AdmissionContext) -> bool:
        if self._admit(context) is not True:
            return False
        destinations = context.governance.allowed_destinations()
        if destinations is not None and self._gate.destination not in destinations:
            return False
        self._gate.require(context.policies, "lookup", {self._key: self._columns[self._key]})
        return True

    def apply(self, request: GovernedObject | bytes | str) -> bytes:
        """Receive signed TN wire data or its parsed snapshot and return signed receipt bytes."""
        data = self._session.receive(request, use=self._gate.use, decide=self._accept)
        sealed = data.snapshot
        key = data.get(self._key)
        if not isinstance(key, str) or not key:
            raise ValueError("Expected a nonempty text key")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            prior = self.connection.execute(
                f"SELECT source_id, result_wire FROM effects WHERE {self._key_column} = ?", (key,)
            ).fetchone()
            if prior is not None:
                if prior[0] != sealed.id:
                    raise ValueError("Business key already belongs to a different signed request")
                wire = bytes(prior[1])
            else:
                wire = self._insert(sealed, data)
            self.connection.commit()
            return wire
        except BaseException:
            self.connection.rollback()
            raise

    def _insert(self, sealed, data):
        self._gate.require(data.policies, "insert", self._columns, actions=("verify_stored_fields",))
        values = tuple(data.get(field) for field in self._columns)
        if any(type(v) not in (int, float, str) for v in values):
            raise ValueError("Expected a text or numeric scalar for each stored field")
        if any(type(v) is int and not -(2**63) <= v < 2**63 for v in values):
            raise ValueError("Expected an integer in the SQLite range")
        if any(type(v) is float and not math.isfinite(v) for v in values):
            raise ValueError("Expected finite SQLite values")
        receipt = self._receipt
        row = dict(zip(self._columns.values(), values, strict=True))
        draft = data.derive(receipt.object_type, row)
        reply = draft.release(to=receipt.destination, use=receipt.use,
                              object_type=receipt.object_type, decide=receipt.decide)
        wire = bytes(reply)
        request = (sealed.id, bytes(sealed))
        self.connection.execute("INSERT INTO inbox VALUES (?, ?)", request)
        parameters = ", ".join("?" for _ in values)
        self.connection.execute(
            f"INSERT INTO effects ({self._names}, source_id, result_id, result_wire) "
            f"VALUES ({parameters}, ?, ?, ?)",
            (*values, sealed.id, reply.id, wire),
        )
        self.connection.execute("INSERT INTO outbox(result_id, wire) VALUES (?, ?)", (reply.id, wire))
        self._verify_stored_fields(request, values, reply.id, wire)
        return wire

    def _verify_stored_fields(self, request, values, result_id, wire):
        source_id, _ = request
        received = self.connection.execute(
            "SELECT source_id, wire FROM inbox WHERE source_id = ?", (source_id,)
        ).fetchone()
        stored = self.connection.execute(
            f"SELECT {self._names}, result_id, result_wire FROM effects WHERE source_id = ?", (source_id,)
        ).fetchone()
        queued = self.connection.execute(
            "SELECT wire, sent FROM outbox WHERE result_id = ?", (result_id,)
        ).fetchone()
        if received != request or stored != (*values, result_id, wire) or queued != (wire, 0):
            raise UseDenied("Stored row differs from the signed request or receipt")

    def pending(self) -> Iterator[tuple[str, bytes]]:
        """Yield IDs and signed wire bytes for the configured receipt destination."""
        after = 0
        while True:
            rows = self.connection.execute(
                "SELECT rowid, result_id, wire FROM outbox "
                "WHERE sent = 0 AND rowid > ? ORDER BY rowid LIMIT 128", (after,)
            ).fetchall()
            if not rows:
                return
            after = rows[-1][0]
            for _, result_id, wire in rows:
                yield result_id, wire

    def mark_sent(self, result_id: str) -> None:
        """Record acknowledgement only after successful delivery."""
        cursor = self.connection.execute("UPDATE outbox SET sent = 1 WHERE result_id = ?", (result_id,))
        if cursor.rowcount != 1:
            raise KeyError("Unknown receipt")

    def close(self) -> None:
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()
