import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import polars as pl
import pytest

from tn_polars import CompiledPolicy, PolicyDenied
from tn_polars.build import build_opa_wasm
from tn_polars.builder import GovernedPolars
from tn_polars.registry import UnityCatalogRegistry

TN_BODY = {
    "instruction": "Compute only the requested analytical transformation.",
    "use_for": "Internal risk reporting.",
    "do_not_use_for": "External disclosure.",
    "on_violation_or_error": "Record a policy violation.",
    "policy": "tn://policy/desk-risk@1",
}

POLICY_DOC = {
    "schema": "tn.polars-policy.v1",
    "policy_ref": TN_BODY["policy"],
    "fields": {"account_id": "public", "notional": "public",
               "var_95": "confidential", "credit_spread": "confidential"},
    "release": {"public": {"allow_aggregates": True, "min_group_size": 5}},
}


class FakeUnityCatalog(BaseHTTPRequestHandler):
    volumes = {}
    posted = []

    def do_GET(self):
        name = self.path.rsplit("/", 1)[-1]
        if name in self.volumes:
            self._reply(200, {"storage_location": self.volumes[name]})
        else:
            self._reply(404, {"error_code": "NOT_FOUND"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        type(self).posted.append((self.path, json.loads(body or b"{}")))
        self._reply(200, {})

    def _reply(self, status, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture()
def fake_uc():
    server = HTTPServer(("127.0.0.1", 0), FakeUnityCatalog)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    FakeUnityCatalog.volumes = {}
    FakeUnityCatalog.posted = []
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def publish_bundle(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    policy = CompiledPolicy.from_dict(POLICY_DOC)
    build_opa_wasm(policy, bundle)
    (bundle / "compiled_policy.json").write_text(json.dumps(POLICY_DOC), encoding="utf-8")
    (bundle / "tn_governance.json").write_text(json.dumps(TN_BODY), encoding="utf-8")
    (bundle / "profile.json").write_text(json.dumps({
        "dtypes": {"account_id": "String", "notional": "Float64",
                   "var_95": "Float64", "credit_spread": "Float64"},
    }), encoding="utf-8")
    return bundle


def test_registry_two_liner_resolves_and_releases(fake_uc, tmp_path):
    bundle = publish_bundle(tmp_path)
    FakeUnityCatalog.volumes["risk.bbg.enrich"] = bundle.as_uri()
    registry = UnityCatalogRegistry(fake_uc, "risk", "bbg")

    prepared = GovernedPolars.prepare(registry.get("enrich"))
    frame = pl.LazyFrame({
        "account_id": ["a1"], "notional": [1_000_000.0],
        "var_95": [12.5], "credit_spread": [140.0],
    })
    governed = prepared.load(frame)
    artifact = governed.select("account_id", "notional").release(
        tmp_path / "out.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["policy_ref"] == TN_BODY["policy"]
    assert manifest["covered_columns"] == []


def test_registry_dtype_pin_comes_from_catalog_profile(fake_uc, tmp_path):
    bundle = publish_bundle(tmp_path)
    FakeUnityCatalog.volumes["risk.bbg.enrich"] = bundle.as_uri()
    registry = UnityCatalogRegistry(fake_uc, "risk", "bbg")
    prepared = GovernedPolars.prepare(registry.get("enrich"))
    drifted = pl.LazyFrame({
        "account_id": ["a1"], "notional": [1.0],
        "var_95": ["12.5"], "credit_spread": [1.0],
    })
    with pytest.raises(PolicyDenied, match="declares Float64"):
        prepared.load(drifted)


def test_incomplete_bundle_names_missing_files(fake_uc, tmp_path):
    bundle = tmp_path / "thin"
    bundle.mkdir()
    (bundle / "compiled_policy.json").write_text(json.dumps(POLICY_DOC), encoding="utf-8")
    FakeUnityCatalog.volumes["risk.bbg.enrich"] = bundle.as_uri()
    registry = UnityCatalogRegistry(fake_uc, "risk", "bbg")
    with pytest.raises(PolicyDenied, match="tn_governance.json"):
        registry.get("enrich")


def test_register_release_posts_external_delta_table(fake_uc, tmp_path):
    registry = UnityCatalogRegistry(fake_uc, "risk", "bbg")
    full = registry.register_release("risk.numbers", tmp_path / "table",
                                     {"account_id": "STRING", "exposure": "DOUBLE"})
    assert full == "risk.bbg.risk_numbers"
    path, payload = FakeUnityCatalog.posted[-1]
    assert path.endswith("/tables")
    assert payload["data_source_format"] == "DELTA"
    assert payload["storage_location"].startswith("file://")
    assert [c["name"] for c in payload["columns"]] == ["account_id", "exposure"]


def test_missing_feed_halts_with_catalog_authority_message(fake_uc):
    registry = UnityCatalogRegistry(fake_uc, "risk", "bbg")
    with pytest.raises(PolicyDenied, match="HTTP 404"):
        registry.get("absent")


def test_catalog_label_taxonomy_reaches_release_manifest(fake_uc, tmp_path):
    bundle = publish_bundle(tmp_path)
    profile = json.loads((bundle / "profile.json").read_text(encoding="utf-8"))
    profile["labels"] = {"covered": {"name": "Restricted - Vendor Licensed"},
                         "clear": {"name": "Desk Internal"}}
    (bundle / "profile.json").write_text(json.dumps(profile), encoding="utf-8")
    FakeUnityCatalog.volumes["risk.bbg.enrich"] = bundle.as_uri()
    registry = UnityCatalogRegistry(fake_uc, "risk", "bbg")

    prepared = GovernedPolars.prepare(registry.get("enrich"))
    frame = pl.LazyFrame({
        "account_id": ["a1"], "notional": [1.0],
        "var_95": [12.5], "credit_spread": [140.0],
    })
    governed = prepared.load(frame).with_columns(
        (pl.col("var_95") * 2).alias("var_scaled")).select("account_id", "var_scaled")
    artifact = governed.release(tmp_path / "labeled.parquet", to="internal")
    manifest = json.loads(artifact.manifest_path.read_text(encoding="utf-8"))
    assert manifest["sensitivity_label"]["name"] == "Restricted - Vendor Licensed"


def test_local_registry_round_trips_without_any_server(tmp_path):
    from tn_polars.registry import LocalRegistry
    bundle = publish_bundle(tmp_path)
    registry = LocalRegistry(tmp_path / "registry")
    registry.register_feed("enrich", bundle)

    prepared = GovernedPolars.prepare(registry.get("enrich"))
    frame = pl.LazyFrame({
        "account_id": ["a1"], "notional": [1.0],
        "var_95": [12.5], "credit_spread": [140.0],
    })
    governed = prepared.load(frame).select("account_id", "notional")
    artifact = governed.release(tmp_path / "local.parquet", to="internal")
    assert artifact.manifest_path.exists()
    name = registry.register_release("risk.numbers", tmp_path / "t",
                                     {"account_id": "STRING"})
    assert name == "risk.numbers"
    releases = json.loads((tmp_path / "registry" / "releases.json").read_text())
    assert releases["risk.numbers"]["format"] == "DELTA"


def test_local_registry_names_available_feeds_when_missing(tmp_path):
    from tn_polars.registry import LocalRegistry
    registry = LocalRegistry(tmp_path / "registry")
    registry.register_feed("other_feed", tmp_path)
    with pytest.raises(PolicyDenied, match="other_feed"):
        registry.get("enrich")
