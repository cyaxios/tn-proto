"""Destination limits apply to the signed result independently of policy reuse."""

import pytest
import tn

from test_governed_application_session import POLICY

USE = tn.UseContext("hello", "greeting", "read")


def issue(session, *destinations):
    data = session.create({"message": "hello"}, session.policy("hello.message"))
    data.restrict_destinations(list(destinations))
    return data.release(use=USE, to=destinations[0], decide=lambda ctx: ctx.writer == session.did)


def read(session, publication):
    return session.receive(publication, use=USE, decide=lambda ctx: ctx.writer == session.did)


def test_same_policy_distinct_limits_and_linked_output():
    with tn.Session(POLICY) as session:
        a = issue(session, "first", "both")
        b = issue(session, "second", "both")
        left, right = read(session, a), read(session, b)
        assert left.governance.allowed_destinations() == {"first", "both"}
        assert right.governance.allowed_destinations() == {"second", "both"}
        assert read(session, a).governance.allowed_destinations() == {"first", "both"}
        child = left.derive("hello.count", {"count": 2}, inputs=[right])
        unlinked = left.policy_output("hello.count", {"default": {"count": 2}}, inputs=[right])
        assert child.governance.allowed_destinations() == unlinked.governance.allowed_destinations() == {"both"}
        child.restrict_destinations(["first", "both"])
        with pytest.raises(tn.UseDenied):
            child.release(use=USE, to="first", decide=lambda _: pytest.fail("unexpected decision"))
        assert child.history == []
        publication = child.release(use=USE, to="both", decide=lambda ctx: ctx.destination == "both")
        result = read(session, publication)
        assert result.governance.allowed_destinations() == {"both"}
        assert [s.object_id for s in result.governance.sources] == [a.id, b.id]


def test_disjoint_join_and_configured_release_refuse_before_signing():
    with tn.Session(POLICY) as session:
        session.configure_release(
            use=USE, to="other", object_type="hello.count",
            decide=lambda _: pytest.fail("a release plan cannot widen the input limit"),
        )
        first = read(session, issue(session, "first"))
        second = read(session, issue(session, "second"))
        with pytest.raises(ValueError, match="destination"):
            first.derive("hello.count", {"count": 2}, inputs=[second])
        with pytest.raises(tn.UseDenied):
            first.derive("hello.count", {"count": 1}).release(purpose="greeting")
        assert first.governance.allowed_destinations() == {"first"}
