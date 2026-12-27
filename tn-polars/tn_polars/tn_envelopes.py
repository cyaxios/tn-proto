"""Signed TN records for a trading desk's release and compliance events."""
from pathlib import Path
from threading import RLock

AGENTS_MD_RELATIVE = Path(".tn") / "config" / "agents.md"
_APPEND_LOCK = RLock()
_AUDIT_POLICY = """---
version: 1
schema: tn-agents-policy@v1
---
# TN Agents Policy

## {event_type}

### instruction
Record the event for the desk audit trail.

### use_for
Internal compliance review.

### do_not_use_for
Authorization of a release or redistribution of the record.

### consequences
Disclosure of internal desk activity.

### on_violation_or_error
Stop and report the audit failure.
"""


class DeskLedger:
    """A local ledger with signed, encrypted events and a persistent TN identity."""

    def __init__(self, project_dir, ceremony, ceremony_dir, store):
        from tn.providers import PolicyDirectory, Providers

        self.project_dir = project_dir
        self.ceremony = ceremony
        self.ceremony_dir = ceremony_dir
        self._path = ceremony_dir / "logs" / "default.ndjson"
        self._identity = store.resolve(ceremony)
        directory = PolicyDirectory()
        directory.trust(self._identity)
        self._providers = Providers(store, store, directory)
        self._offset = 0
        self._previous = None
        self._sequence = 0

    @classmethod
    def open(cls, project_dir, *, ceremony="desk", agents_md=None, identity_dir=None):
        from tn.providers import FileKeyStore

        if not ceremony or ceremony == ".." or Path(ceremony).name != ceremony:
            raise ValueError("Expected a ceremony name")
        project_dir = Path(project_dir).resolve()
        base = project_dir / ".tn" / ceremony
        (base / "logs").mkdir(parents=True, exist_ok=True)
        keys = Path(identity_dir).resolve() if identity_dir is not None else base / "keys"
        path = keys / f"{ceremony}.json"
        if path.exists() or (base / "logs" / "default.ndjson").exists():
            store = FileKeyStore.open(path)
        else:
            store = FileKeyStore.create(path, ceremony, ["events"], cipher="btn")
        ledger = cls(project_dir, ceremony, base, store)
        if agents_md is not None:
            policy_path = base / AGENTS_MD_RELATIVE
            policy_path.parent.mkdir(parents=True, exist_ok=True)
            policy_path.write_text(agents_md, encoding="utf-8")
        return ledger

    def _policy(self, event_type):
        from tn import Governance

        path = self.ceremony_dir / AGENTS_MD_RELATIVE
        if not path.exists():
            return None
        try:
            return Governance.from_markdown(
                self._identity.did, path.read_text(encoding="utf-8"),
                AGENTS_MD_RELATIVE.as_posix(), event_type)
        except ValueError as error:
            if "policy has no section for " not in str(error):
                raise
            return None

    def directive(self, event_type):
        """Look up a configured directive without granting rights to uncovered events."""
        policy = self._policy(event_type)
        return policy.get("on_violation_or_error") if policy is not None else None

    def _session(self):
        return self._providers.session(self.ceremony, workflows=[])

    def log(self, event_type, **fields):
        from tn import Governance

        policy = self._policy(event_type)
        if policy is None:
            policy = Governance.from_markdown(
                self._identity.did, _AUDIT_POLICY.format(event_type=event_type),
                "audit.md", event_type)
        with _APPEND_LOCK, self._session() as session, self._path.open("a+b") as stream:
            if stream.tell() < self._offset:
                raise ValueError("Truncated desk ledger")
            stream.seek(self._offset)
            for _, snapshot, _ in self._records(session, stream):
                self._advance(stream, snapshot)
            payload = {"fields": fields, "previous": self._previous,
                       "sequence": self._sequence, "ceremony": self.ceremony}
            event = session.create(payload, policy, group="events")
            stream.write(event.forward() + b"\n")
            stream.flush()
            self._advance(stream, event.snapshot)

    def _advance(self, stream, snapshot):
        self._offset = stream.tell()
        self._sequence += 1
        self._previous = snapshot.id

    def _records(self, session, stream):
        from tn import UseContext

        def trusted(context):
            return context.writer == context.governance.governed_by == self._identity.did

        use = UseContext(self.ceremony, "audit", "read")
        previous, sequence = (self._previous, self._sequence) if stream.tell() else (None, 0)
        for wire in stream:
            if not wire.endswith(b"\n"):
                raise ValueError("Incomplete desk ledger record")
            event = session.receive(wire, use=use, groups=["events"], decide=trusted)
            payload = event.get(group="events")
            if (payload["previous"] != previous or payload["sequence"] != sequence
                    or payload["ceremony"] != self.ceremony):
                raise ValueError("Invalid desk ledger chain")
            snapshot = event.snapshot
            yield payload, snapshot, event.governance
            sequence += 1
            previous = snapshot.id

    def entries(self):
        if not self._path.exists():
            return []
        entries = []
        with _APPEND_LOCK, self._session() as session, self._path.open("rb") as stream:
            for payload, snapshot, policy in self._records(session, stream):
                envelope = snapshot.envelope
                entries.append({
                    "event_type": snapshot.object_type, "did": snapshot.writer,
                    "sequence": payload["sequence"], "prev_hash": payload["previous"],
                    "timestamp": envelope["timestamp"], "row_hash": snapshot.id,
                    "signature": envelope["signature"],
                    "fields": {**payload["fields"], **policy.fields},
                })
        return entries

    def raw_envelopes(self):
        """Return the signed TN envelopes with their sealed groups intact."""
        if not self._path.exists():
            return []
        with _APPEND_LOCK, self._session() as session, self._path.open("rb") as stream:
            return [session.verify(line).envelope for line in stream]
