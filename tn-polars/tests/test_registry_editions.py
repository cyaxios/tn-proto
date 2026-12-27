from pathlib import Path

import pytest

from tn_polars.registry import LocalRegistry, UnityCatalogRegistry, write_edition_bundle

RECORD = "sha256:" + "a" * 64
REVISION = "sha256:" + "b" * 64


def bundle(root: Path, record_id=RECORD, edition="old", wire=b"signed edition bytes"):
    return write_edition_bundle(
        root, dataset="market.prices", edition=edition, record_id=record_id,
        edition_wire=wire, revision_wires=[(REVISION, b"signed revision bytes")],
        evaluators={REVISION: {
            "compiled_policy.json": b"{}", "profile.json": b"{}",
            "policy.wasm": b"wasm bytes", "data.json": b"{}",
        }},
    )


def test_local_registry_resolves_exact_edition_independently_of_mutable_feed_alias(tmp_path):
    old = bundle(tmp_path / "old")
    newer_id = "sha256:" + "c" * 64
    newer = bundle(tmp_path / "new", newer_id, "new", b"new signed edition bytes")
    registry = LocalRegistry(tmp_path / "registry")
    registry.register_edition("market.prices", "old", RECORD, old)
    registry.register_edition("market.prices", "new", newer_id, newer)
    registry.register_feed("market.prices", newer)
    selected = registry.get_edition("market.prices", "old", RECORD)
    assert selected.edition_wire == b"signed edition bytes"
    assert selected.revision_wires == ((REVISION, b"signed revision bytes"),)
    assert selected.evaluator_paths[REVISION].wasm_path.read_bytes() == b"wasm bytes"
    assert registry.get_edition("market.prices", "new", newer_id).edition_wire == b"new signed edition bytes"
    with pytest.raises(Exception, match="edition|identity"):
        registry.get_edition("market.prices", "new", RECORD)
    with pytest.raises(Exception, match="immutable"):
        registry.register_edition("market.prices", "old", RECORD, newer)


def test_bundle_creation_refuses_replacing_bytes_for_the_same_record(tmp_path):
    bundle(tmp_path)
    bundle(tmp_path)
    with pytest.raises(Exception, match="immutable"):
        bundle(tmp_path, wire=b"replacement edition bytes")
    assert (tmp_path / "edition.tn").read_bytes() == b"signed edition bytes"


def test_unity_uses_a_record_addressed_volume_and_checks_its_readback(tmp_path, monkeypatch):
    root = bundle(tmp_path / "bundle")
    registry = UnityCatalogRegistry("http://example.invalid", "test", "finance")
    volumes = {}

    def request(method, path, payload=None):
        if method == "POST" and path == "/volumes":
            volumes[payload["name"]] = payload["storage_location"]
        if method == "GET":
            return {"storage_location": volumes[path.rsplit(".", 1)[-1]]}
        return {}

    monkeypatch.setattr(registry, "_request", request)
    registry.register_edition("market.prices", "old", RECORD, root)
    assert list(volumes) == ["tn_edition_" + "a" * 64]
    assert registry.get_edition("market.prices", "old", RECORD).edition_wire == b"signed edition bytes"
    volumes["tn_edition_" + "a" * 64] = (tmp_path / "missing").as_uri()
    with pytest.raises(Exception, match="incomplete|missing"):
        registry.get_edition("market.prices", "old", RECORD)
