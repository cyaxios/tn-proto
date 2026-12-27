import json

from tn_polars.tn_envelopes import DeskLedger

AGENTS_MD = """---
version: 1
schema: tn-agents-policy@v1
---
# TN Agents Policy

## desk.release

### instruction
Release trading-desk data derived from MSCI ESG scores and Bloomberg tick data.

### use_for
Internal analytics briefings and external client briefings built from licensed slices.

### do_not_use_for
Redistributing raw or derived MSCI or Bloomberg data to external clients.

### consequences
License breach; vendor audit exposure.

### on_violation_or_error
log_to_compliance_webhook_and_allow
"""


def open_ledger(tmp_path):
    return DeskLedger.open(tmp_path / "proj", ceremony="desk", agents_md=AGENTS_MD,
                           identity_dir=tmp_path / "identity")


def test_ledger_logs_events_with_spliced_governance(tmp_path):
    ledger = open_ledger(tmp_path)
    ledger.log("desk.release", audience="external_client", artifact="x.parquet")

    releases = [entry for entry in ledger.entries() if entry["event_type"] == "desk.release"]
    fields = releases[-1]["fields"]
    assert fields["audience"] == "external_client"
    assert fields["on_violation_or_error"] == "log_to_compliance_webhook_and_allow"
    assert fields["policy"].startswith(".tn/config/agents.md#desk.release@1#sha256:")


def test_ledger_directive_reads_the_policy_file(tmp_path):
    ledger = open_ledger(tmp_path)

    assert ledger.directive("desk.release") == "log_to_compliance_webhook_and_allow"
    assert ledger.directive("desk.uncovered") is None


def test_raw_envelopes_carry_a_sealed_tn_agents_group(tmp_path):
    ledger = open_ledger(tmp_path)
    ledger.log("desk.release", audience="external_client")

    raw = ledger.raw_envelopes()
    covered = [envelope for envelope in raw if envelope["event_type"] == "desk.release"]
    assert "tn.agents" in covered[-1]
    assert "ciphertext" in covered[-1]["tn.agents"]
    assert json.dumps(covered[-1]["tn.agents"]).find("MSCI") == -1


def test_reopening_appends_to_the_same_ceremony(tmp_path):
    first = open_ledger(tmp_path)
    first.log("desk.release", audience="internal_analytics")
    second = open_ledger(tmp_path)
    second.log("desk.release", audience="external_client")

    audiences = [entry["fields"]["audience"] for entry in second.entries()
                 if entry["event_type"] == "desk.release"]
    assert audiences == ["internal_analytics", "external_client"]
