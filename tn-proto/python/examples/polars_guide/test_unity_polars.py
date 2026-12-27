"""Unity assignment changes take effect when the analyst loads a fresh frame."""

import pytest

pytest.importorskip("tn_polars")

from _catalog import FIELDS, INSTRUCTIONS, signed_tables
from queries import average_weight, tables
from tn_polars import PolicyDenied


def test_policy_update_preserves_rows_and_changes_audience(monkeypatch):
    people = tables()["people"]
    with signed_tables({"people": people}) as guide:
        original = average_weight(guide.tables["people"])
        first = guide.publish(original, to="public")
        before = guide.read(first)
        monkeypatch.setitem(FIELDS["people"], "weight", "confidential")
        monkeypatch.setitem(INSTRUCTIONS, "people", "Treat weights and their means as confidential.")
        guide.issue("people", people, edition="v2")
        guide.load()
        fresh = average_weight(guide.tables["people"])
        with pytest.raises(PolicyDenied):
            guide.publish(fresh, to="public")
        current = guide.read(guide.publish(fresh))
        assert current.get("rows", group="result") == before.get("rows", group="result")
        assert current.governance.allowed_destinations() == {"internal"}
        assert current.policies[0].revision_id != before.policies[0].revision_id
        assert guide.read(first).policies[0].revision_id == before.policies[0].revision_id


def test_unsigned_evaluator_change_stops_loading():
    with signed_tables({"people": tables()["people"]}) as guide:
        record = guide.selections["people"].record
        bundle = guide.server.root / record.id[7:]
        directory = bundle / "evaluators" / record.contracts[0].revision_id[7:]
        (directory / "data.json").write_text("{}", encoding="utf8")
        with pytest.raises(PolicyDenied, match="digest"):
            guide.load()


def test_published_edition_is_readable_by_the_polars_registry():
    from tn_polars.registry import UnityCatalogRegistry

    with signed_tables({"people": tables()["people"]}) as guide:
        server = guide.server
        registry = UnityCatalogRegistry(server.url, *server.namespace.split("."))
        record = guide.selections["people"].record
        bundle = registry.get_edition("people", record.edition, record.id)
        assert bundle.edition_wire == bytes(record.object)
        assert set(bundle.evaluator_paths) == {record.contracts[0].revision_id}
