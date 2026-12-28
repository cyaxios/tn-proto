"""A changed or unavailable policy assignment must withhold the report."""

from dataclasses import replace
from urllib.error import URLError
from uuid import uuid4

import pytest
from duckdb_catalog import BALANCES, PURPOSE, SALES_RULE, peers, sales_rows
from duckdb_queries import revenue
from tn import governed as g
from tn_catalog import CatalogError, UnityCatalog
from tn_catalog.testing import UnityFixture
from tn_duckdb import connect, connection


@pytest.fixture
def published():
    with peers() as demo, UnityFixture() as server:
        sales = demo.issue(SALES_RULE, sales_rows())
        demo.publish(server, [sales])
        yield demo, server, sales[1], demo.online(server, "public")


@pytest.mark.parametrize("fault", ["missing", "replaced", "redirected"])
def test_volume_must_match_assignment(published, fault):
    _, server, _, con = published
    volume, = server.volumes.values()
    if fault == "missing":
        server.volumes.clear()
    elif fault == "replaced":
        volume["volume_id"] = str(uuid4())
    else:
        volume["storage_location"] = server.root.resolve().as_uri()
    with pytest.raises(CatalogError):
        revenue(con)


@pytest.mark.parametrize("wrong_table", [False, True], ids=["missing", "other-table"])
def test_assignment_must_identify_sales(published, wrong_table):
    demo, server, _, con = published
    key, = server.entries
    server.entries.clear()
    if wrong_table:
        demo.publish(server, [demo.issue(BALANCES, [])])
        server.entries[key] = next(iter(server.entries.values()))
    with pytest.raises(CatalogError):
        revenue(con)


def metadata(server, selection, kind):
    folder = server.root / selection.record.id[7:]
    if kind == "edition":
        return folder / "edition.tn"
    identity = selection.record.contracts[0].revision_id[7:]
    return folder / "revisions" / f"{identity}.tn"


@pytest.mark.parametrize("kind", ["edition", "revision"])
def test_missing_metadata(published, kind):
    _, server, selection, con = published
    path = metadata(server, selection, kind)
    path.rename(path.with_suffix(".missing"))
    with pytest.raises(CatalogError):
        revenue(con)


@pytest.mark.parametrize("kind", ["edition", "revision"])
def test_altered_metadata(published, kind):
    _, server, selection, con = published
    path = metadata(server, selection, kind)
    wire = bytearray(path.read_bytes())
    wire[len(wire) // 2] ^= 1
    path.write_bytes(wire)
    with pytest.raises((g.GovernedError, ValueError)):
        revenue(con)


@pytest.mark.parametrize("kind", ["edition", "revision"])
def test_valid_metadata_for_another_edition_is_rejected(published, kind):
    demo, server, previous, con = published
    changed = demo.issue(replace(SALES_RULE, public_minimum=3), sales_rows(), edition="v2")
    demo.publish(server, [changed])
    metadata(server, changed[1], kind).write_bytes(metadata(server, previous, kind).read_bytes())
    with pytest.raises(CatalogError):
        revenue(con)


def test_valid_signer_must_be_the_configured_authority(published):
    demo, server, _, _ = published
    catalog = UnityCatalog(server.url, server.namespace, root=server.root, authority=demo.analyst.did,
                           source=lambda _: pytest.fail("untrusted issuer reached the source reader"))
    con = connect(demo.analyst, catalog=catalog, purpose=PURPOSE, audience="public",
                  accept=lambda _: True, release=lambda _: True)
    with pytest.raises(CatalogError):
        revenue(con)


def test_different_signed_source_for_same_policy(published):
    demo, server, selection, con = published
    other, _ = demo.issue(SALES_RULE, sales_rows()[:1], edition="other")
    server.sources[selection.source_object_id] = other
    with pytest.raises((g.GovernedError, ValueError)):
        revenue(con)


def test_change_during_calculation_withholds_result(published, monkeypatch):
    demo, server, _, con = published
    original = connection.calculate
    changed = demo.issue(replace(SALES_RULE, public_minimum=3), sales_rows(), edition="v2")

    def calculate(*args, **kwargs):
        result = original(*args, **kwargs)
        demo.publish(server, [changed])
        return result

    monkeypatch.setattr(connection, "calculate", calculate)
    with pytest.raises(CatalogError):
        revenue(con)


def test_outage_after_success_cannot_reuse_previous_assignment():
    with peers() as demo:
        with UnityFixture() as server:
            demo.publish(server, [demo.issue(SALES_RULE, sales_rows())])
            con = demo.online(server, "public")
            assert revenue(con).fetchall()
        with pytest.raises(CatalogError) as error:
            revenue(con)
        assert isinstance(error.value.__cause__, URLError)


def test_remote_http_is_refused_before_lookup(published):
    demo, server, _, _ = published
    with pytest.raises(CatalogError, match="HTTPS"):
        UnityCatalog("http://catalog.invalid", server.namespace, root=server.root,
                     authority=demo.publisher.did, source=server.sources.__getitem__)


def test_incomplete_policy_index(published, monkeypatch):
    _, server, _, con = published
    lookup = server.lookup

    def incomplete(path):
        response = lookup(path)
        if "/schemas/" in path:
            response["properties"].pop("tn_manifest_sha256")
        return response

    monkeypatch.setattr(server, "lookup", incomplete)
    with pytest.raises(CatalogError, match="incomplete"):
        revenue(con)


@pytest.mark.parametrize("step", ["dataset_edition", "policy_revision", "resolve_source"])
def test_catalog_refusal_stops_before_requesting_sealed_rows(published, monkeypatch, step):
    from tn.policy import Decision, OpaEvaluator

    _, _, _, con = published
    observations = []
    original = OpaEvaluator.decide

    def refuse(self, request):
        key = request.get("group", request["operation"])
        observations.append(key)
        if key == step:
            return Decision(True, "unexpected action", "test", ({"action": "send_elsewhere"},))
        return original(self, request)

    monkeypatch.setattr(OpaEvaluator, "decide", refuse)
    monkeypatch.setattr(con._catalog, "_source", lambda _: pytest.fail("Refused source was fetched"))
    with pytest.raises(CatalogError, match="action refused"):
        revenue(con)
    assert observations[-1] == step


def test_catalog_checks_signed_metadata_and_requested_use(published, monkeypatch):
    from tn.policy import OpaEvaluator

    _, _, selection, con = published
    requests = []
    original = OpaEvaluator.decide

    def capture(self, request):
        if request["operation"] in {"inspect_metadata", "resolve_source"}:
            requests.append(request)
        return original(self, request)

    monkeypatch.setattr(OpaEvaluator, "decide", capture)
    assert revenue(con).fetchall()
    edition, revision, fetch = requests
    assert edition["object_id"] == selection.edition_record_id
    assert revision["object_id"] == selection.record.contracts[0].revision_id
    assert fetch["source_id"] == selection.source_object_id
    rules = con._catalog._access._rules
    for request in [
        edition | {"group": "input"}, revision | {"expected_id": edition["object_id"]},
        fetch | {"use": fetch["use"] | {"purpose": "another purpose"}},
        fetch | {"scope": "different_table"}, fetch | {"writer": "untrusted"},
        fetch | {"selected_revision": "obsolete"}, fetch | {"selected_source_id": "wrong"},
    ]:
        assert original(rules, request).allow is False
