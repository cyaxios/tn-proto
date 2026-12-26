"""Contract, publication and session boundaries of linked results."""

import pytest
import tn

from test_governed_application_session import POLICY


def message(session):
    return session.create({"message": "hello"}, session.policy("hello.message"))


def test_local_edits_only_get_an_identity_at_release():
    with tn.Session(POLICY, groups=["default", "report"]) as session:
        source = message(session)
        original = source.snapshot
        source.set("message", "goodbye")
        result = source.derive("hello.count", {"count": 7}, group="report")
        assert result.get("count") == 7
        assert result.sources[0].references(original)
        assert source.has_unreleased_changes
        updated = source.release(
            use=tn.UseContext("hello", "greeting", "publish"), to="reader",
            decide=lambda ctx: ctx.writer == session.did and ctx.destination == "reader",
        )
        next_result = source.derive("hello.count", {"count": 7})
        assert next_result.sources[0].references(updated)
        assert not next_result.sources[0].references(original)
        assert result.sources[0].references(original)


def test_policy_only_output_still_has_no_source():
    with tn.Session(POLICY) as session:
        source = message(session)
        unlinked = source.policy_output("hello.count", {"default": {"count": 5}})
        assert unlinked.sources == []
        with pytest.raises(ValueError, match="signed source"):
            unlinked.derive("hello.count", {"count": 5})
        with pytest.raises(ValueError, match="signed source"):
            source.derive("hello.count", {"count": 5}, inputs=[unlinked])


def test_derive_checks_group_and_session():
    with tn.Session(POLICY) as first, tn.Session(POLICY) as second:
        source = message(first)
        with pytest.raises(TypeError, match="same session"):
            source.derive("hello.count", {"count": 5}, inputs=[message(second)])
        with pytest.raises(ValueError):
            source.derive("hello.count", {"count": 5}, group="tn.agents")
        assert source.get("message") == "hello"
    with pytest.raises(tn.SessionClosed):
        source.derive("hello.count", {"count": 5})
