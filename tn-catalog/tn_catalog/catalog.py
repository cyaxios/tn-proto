"""Admit the signed policy and edition named by the active Unity assignment."""

from dataclasses import dataclass
from pathlib import Path

from tn import governed as g

from .access import CatalogAccess
from .unity import CatalogError, Unity, check, digest


@dataclass(frozen=True)
class Table:
    selection: g.DatasetSelection
    policy: g.Governance
    wire: bytes
    path: Path


def _opened(session, path, group, expected_id, access, use):
    check(path.resolve(strict=True) == path and path.is_file(), "invalid metadata path")
    with path.open("rb") as stream:
        wire = stream.read(2**24 + 1)
    check(len(wire) <= 2**24, "oversized TN metadata")
    obj = session.verify(wire)
    check(obj.writer == access.authority, "unexpected metadata signer")
    access.inspect(obj, expected_id, group)
    inspect = g.UseContext(use.application, use.purpose, "inspect_metadata")
    grant = session.governance(obj).accept(
        use=inspect, groups=[group],
        decide=lambda ctx: ctx.writer == access.authority and ctx.use_context == inspect,
    )
    return session.open(grant, [group])


def _selection(session, name, identity, folder, access, use):
    authority = access.authority
    opened = _opened(session, folder / "edition.tn", "dataset_edition", identity, access, use)
    record = g.DatasetEdition.from_opened(opened)
    check(record.id == identity and record.dataset == name, "wrong active edition")
    check(len(record.contracts) == 1, "expected one signed policy per table")
    contract = record.contracts[0]
    path = folder / "revisions" / (digest(contract.revision_id) + ".tn")
    opened = _opened(session, path, "policy_revision", contract.revision_id, access, use)
    revision = g.PolicyRevision.from_opened(opened)
    check(revision.id == contract.revision_id and revision.scope == contract.scope == name,
          "wrong policy revision or scope")
    dag, catalog = g.PolicyDag(), g.DatasetCatalog()
    dag.admit(revision, lambda item, _: item.writer == authority)
    policy = dag.select(revision.id, name, lambda item: item.writer == authority)
    catalog.admit(record, dag, lambda item: item.writer == authority)
    return catalog.select(name, record.edition, identity, use), policy


@dataclass(frozen=True)
class Snapshot:
    tables: dict[str, Table]
    _unity: Unity
    _pointers: dict

    def confirm(self):
        """Withhold a result if the active assignments changed during the operation."""
        check(self._unity.current(self._pointers) == self._pointers, "active policy changed during query")


class UnityCatalog:
    """Resolve signed table editions using a configured registry and a separate source store."""

    def __init__(self, url, namespace, *, root, authority, source, token=None):
        check(isinstance(authority, str) and authority and callable(source),
              "expected a trusted authority and source reader")
        self._unity = Unity(url, namespace, root, token)
        self._access, self._source = CatalogAccess(authority), source

    def resolve(self, session, datasets, use):
        names = tuple(datasets)
        check(names and len(names) == len(set(names)), "expected distinct datasets")
        pointers = self._unity.current(names)
        tables = {key: self._table(session, key, pointer, use) for key, pointer in pointers.items()}
        return Snapshot(tables, self._unity, pointers)

    def _table(self, session, name, pointer, use):
        try:
            folder = self._unity.directory(*pointer)
            selection, policy = _selection(
                session, name, "sha256:" + pointer[0], folder, self._access, use,
            )
            self._access.resolve(selection, policy, use)
            wire = self._source(selection.source_object_id)
            check(isinstance(wire, bytes), "expected a sealed source")
            obj = session.verify(wire)
            check(obj.id == selection.source_object_id, "wrong signed source")
            selection.verify_source(session.governance(obj), use, selection.record.source_groups)
            return Table(selection, policy, wire, folder)
        except (OSError, KeyError) as exc:
            raise CatalogError(f"missing signed input for {name}") from exc
