"""Exercise the Python receipt path with self-contained governance."""

import json

import pytest
import tn

from test_governed_sessions import POLICY


USE = tn.UseContext("analysis", "research", "aggregate")


@pytest.fixture(autouse=True)
def inline_settings(monkeypatch):
    for name in ("CACHE", "CACHE_MIB", "DELIVERY", "STORE", "ENCODING"):
        monkeypatch.delenv(f"TN_GOVERNANCE_{name}", raising=False)


def sample(session, count):
    draft = session.draft("research.sample").group("observations", {"count": count})
    return session.seal(draft)


@pytest.mark.parametrize("cache", ["off", "on"])
@pytest.mark.parametrize("encoding,layout", [("native", "inline"), ("zstd", "inline"), ("zstd", "split")])
def test_same_rules_keep_distinct_cells_and_require_a_decision_for_each_read(
    monkeypatch, cache, encoding, layout
):
    monkeypatch.setenv("TN_GOVERNANCE_LAYOUT", layout)
    monkeypatch.setenv("TN_GOVERNANCE_CACHE", cache)
    monkeypatch.setenv("TN_GOVERNANCE_ENCODING", encoding)
    document = POLICY.replace("Create an aggregate report.", "Aggregate by department. " * 80)
    with tn.Session(document, groups=["observations"]) as session:
        first, other = sample(session, 12), sample(session, 18)
        assert first.id != other.id
        hashes = first.envelope["tn.agents"]["field_hashes"]
        assert hashes == other.envelope["tn.agents"]["field_hashes"]
        calls = []

        def decide(context):
            calls.append(context.object.id)
            return context.writer == session.did and len(calls) != 2

        def read(wire):
            value = session.receive(wire, use=USE, groups=["observations"], decide=decide)
            return value.get("count", group="observations")

        assert read(first.wire) == 12
        with pytest.raises(tn.governed.UseDenied):
            read(first.wire)
        assert read(other.wire) == 18
        assert read(first.wire) == 12
        assert calls == [first.id, first.id, other.id, first.id]


def test_repeat_still_checks_signature_and_reader_keys(monkeypatch):
    monkeypatch.setenv("TN_GOVERNANCE_CACHE", "on")
    with tn.Session(POLICY, groups=["observations"]) as writer:
        obj = sample(writer, 12)
        assert writer.governance(writer.verify(obj.wire)).object.id == obj.id
        row = json.loads(obj.wire)
        row["signature"] = "invalid"
        with pytest.raises(tn.governed.GovernedError):
            writer.receive(
                json.dumps(row), use=USE, groups=["observations"], decide=lambda _: True
            )
        with tn.Session(POLICY, groups=["observations"]) as unrelated:
            with pytest.raises(tn.governed.NotEntitled):
                unrelated.governance(unrelated.verify(obj.wire))
