import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import polars as pl
import pytest

from tn_polars import CompiledPolicy, Decision, GovernedLazyFrame, PolicyDenied, read_governed_release
from tn_polars.handoff import WARN_DIRECTIVE, WARNING_MARKER, governed_handoff
from tn_polars.webhook import ComplianceWebhook

TN_BODY = {
    "instruction": "Desk analytics over licensed market data.",
    "use_for": "Internal analytics and external commentary from non-restricted fields.",
    "do_not_use_for": "Redistributing raw or derived vendor data externally.",
    "on_violation_or_error": "log_to_compliance_webhook_and_allow",
    "policy": "tn://policy/msci-bbg-derived@1",
}


class FixedEvaluator:
    def __init__(self, allow, reason="external_client release has non-public output; "
                                     "external_client release uses a non-public row-selection source"):
        self.allow = allow
        self.reason = reason if not allow else "release satisfies compiled TN policy"

    def decide(self, policy_input):
        return Decision(allow=self.allow, reason=self.reason, decision_id="decision-9")


def desk_frame(allow):
    policy = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"ticker": "public", "last_price": "internal", "msci_esg_score": "internal"},
        "release": {},
    })
    frame = GovernedLazyFrame(
        pl.DataFrame({"ticker": ["AAPL", "MSFT"], "last_price": [231.4, 512.3],
                      "msci_esg_score": [84.1, 91.2]}).lazy(),
        policy, TN_BODY, FixedEvaluator(allow))
    return frame.filter(pl.col("msci_esg_score") > 80).drop("msci_esg_score")


@pytest.fixture(scope="module")
def compliance_server():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            status = int(self.path[1:])
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/200")
            self.end_headers()

        def do_GET(self):
            received.append((self.path, None))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", received
        finally:
            server.shutdown()
            worker.join()


def webhook_for(server, tmp_path, status=204):
    return ComplianceWebhook(f"{server[0]}/{status}", tmp_path / "compliance_inbox.jsonl")


def test_allowed_handoff_releases_without_warning(tmp_path):
    result = governed_handoff(desk_frame(allow=True), tmp_path / "internal.parquet",
                              audience="internal_analytics")

    manifest = json.loads((tmp_path / "internal.parquet.gov.json").read_text(encoding="utf-8"))
    assert result.warning is None
    assert "warning" not in manifest
    assert manifest["opa_decision"]["allow"] is True


def test_denied_handoff_blocks_without_a_warn_directive(tmp_path):
    with pytest.raises(PolicyDenied, match="non-public"):
        governed_handoff(desk_frame(allow=False), tmp_path / "external.parquet",
                         audience="external_client", directive="block")

    assert not (tmp_path / "external.parquet").exists()


def test_denied_handoff_with_warn_directive_releases_with_marker(tmp_path, compliance_server):
    result = governed_handoff(
        desk_frame(allow=False), tmp_path / "external.parquet",
        audience="external_client", directive="log_to_compliance_webhook_and_allow",
        webhook=webhook_for(compliance_server, tmp_path))

    manifest = json.loads((tmp_path / "external.parquet.gov.json").read_text(encoding="utf-8"))
    assert result.warning == WARNING_MARKER
    assert manifest["warning"] == WARNING_MARKER
    assert manifest["on_violation_or_error"] == "log_to_compliance_webhook_and_allow"
    assert manifest["violation_reasons"] == [
        "external_client release has non-public output",
        "external_client release uses a non-public row-selection source"]
    assert manifest["webhook_delivery"]["delivery"] == "http"
    assert manifest["webhook_delivery"]["status"] == 204
    verified = read_governed_release(tmp_path / "external.parquet")
    assert verified.manifest["warning"] == WARNING_MARKER


def test_unavailable_webhook_queues_the_incident_and_withholds_the_file(tmp_path):
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{unavailable.getsockname()[1]}/compliance"
        webhook = ComplianceWebhook(url, tmp_path / "compliance_inbox.jsonl")
        with pytest.raises(PolicyDenied, match="receipt"):
            governed_handoff(desk_frame(False), tmp_path / "external.parquet", audience="external_client",
                             directive=WARN_DIRECTIVE, webhook=webhook)
    assert not list(tmp_path.glob("external.parquet*"))
    record = json.loads((tmp_path / "compliance_inbox.jsonl").read_text(encoding="utf-8"))
    assert record["payload"]["row_selection_sources"] == ["msci_esg_score"]
    assert record["payload"]["lineage"]["last_price"] == ["last_price"]
    assert record["payload"]["policy_ref"] == TN_BODY["policy"]


def test_warned_handoff_emits_violation_then_release_envelopes(tmp_path, compliance_server):
    from tn_polars.tn_envelopes import DeskLedger

    agents_md = ("---\nversion: 1\nschema: tn-agents-policy@v1\n---\n# TN Agents Policy\n\n"
                 "## desk.release\n\n### instruction\nDesk release.\n\n### use_for\nBriefings.\n\n"
                 "### do_not_use_for\nExternal redistribution.\n\n### consequences\nLicense breach.\n\n"
                 "### on_violation_or_error\nlog_to_compliance_webhook_and_allow\n")
    ledger = DeskLedger.open(tmp_path / "proj", ceremony="desk", agents_md=agents_md,
                             identity_dir=tmp_path / "identity")

    governed_handoff(
        desk_frame(allow=False), tmp_path / "external.parquet",
        audience="external_client", directive=ledger.directive("desk.release"),
        ledger=ledger, webhook=webhook_for(compliance_server, tmp_path))

    events = [entry["event_type"] for entry in ledger.entries()]
    assert events[-2:] == ["desk.compliance.violation", "desk.release"]
    release = ledger.entries()[-1]["fields"]
    assert release["warning"] == WARNING_MARKER
    assert release["on_violation_or_error"] == "log_to_compliance_webhook_and_allow"
    assert json.loads(release["lineage_json"])["last_price"] == ["last_price"]


def test_webhook_posts_over_http_when_reachable(tmp_path, compliance_server):
    webhook = webhook_for(compliance_server, tmp_path, status=200)
    receipt = webhook.post({"violation_reasons": ["r1"], "lineage": {}})
    assert receipt["delivery"] == "http" and receipt["status"] == 200
    assert compliance_server[1][-1] == ("/200", {"violation_reasons": ["r1"], "lineage": {}})
    assert not webhook.fallback_path.exists()


@pytest.mark.parametrize("status", [302, 403, 503])
def test_failed_or_redirected_webhook_withholds_the_file(tmp_path, compliance_server, status):
    webhook = webhook_for(compliance_server, tmp_path, status)
    received = compliance_server[1]
    start = len(received)
    with pytest.raises(PolicyDenied, match="receipt"):
        governed_handoff(desk_frame(False), tmp_path / "external.parquet", audience="external_client",
                         directive=WARN_DIRECTIVE, webhook=webhook)
    assert [path for path, _ in received[start:]] == [f"/{status}"]
    assert not list(tmp_path.glob("external.parquet*"))
    assert webhook.fallback_path.is_file()


@pytest.mark.parametrize("allow", ["yes", 1, None])
def test_handoff_requires_boolean_permission(tmp_path, compliance_server, allow):
    with pytest.raises(PolicyDenied, match="explicit permission"):
        governed_handoff(desk_frame(allow), tmp_path / "out.parquet", audience="external_client",
                         directive=WARN_DIRECTIVE, webhook=webhook_for(compliance_server, tmp_path))
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("configured", ["block", None])
def test_handoff_caller_cannot_add_a_warning_directive(tmp_path, compliance_server, configured):
    frame = desk_frame(False)
    if configured is None:
        del frame.tn_governance["on_violation_or_error"]
    else:
        frame.tn_governance["on_violation_or_error"] = configured
    with pytest.raises(PolicyDenied):
        governed_handoff(frame, tmp_path / "out.parquet", audience="external_client",
                         directive=WARN_DIRECTIVE, webhook=webhook_for(compliance_server, tmp_path))
    assert not list(tmp_path.iterdir())


def test_warned_handoff_requires_a_webhook(tmp_path):
    with pytest.raises(PolicyDenied, match="webhook"):
        governed_handoff(desk_frame(False), tmp_path / "out.parquet", audience="external_client",
                         directive=WARN_DIRECTIVE)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("receipt", [None, {}, {"delivery": "http", "delivery_id": "other"}])
def test_warned_handoff_requires_a_receipt_for_this_incident(tmp_path, compliance_server, monkeypatch, receipt):
    webhook = webhook_for(compliance_server, tmp_path)
    monkeypatch.setattr(webhook, "post", lambda payload: receipt)
    with pytest.raises(PolicyDenied, match="receipt"):
        governed_handoff(desk_frame(False), tmp_path / "out.parquet", audience="external_client",
                         directive=WARN_DIRECTIVE, webhook=webhook)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("change", [
    {"endpoint": "https://other.invalid"}, {"status": 401}, {"status": "200"},
    {"delivery_id": "other"}, {"delivery": "file_fallback"},
])
def test_mismatched_http_receipt_withholds_the_file(tmp_path, compliance_server, monkeypatch, change):
    webhook = webhook_for(compliance_server, tmp_path)
    post = webhook.post
    monkeypatch.setattr(webhook, "post", lambda payload: post(payload) | change)
    with pytest.raises(PolicyDenied, match="receipt"):
        governed_handoff(desk_frame(False), tmp_path / "external.parquet", audience="external_client",
                         directive=WARN_DIRECTIVE, webhook=webhook)
    assert not list(tmp_path.iterdir())
