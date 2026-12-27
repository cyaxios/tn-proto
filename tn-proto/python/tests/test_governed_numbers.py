"""Governed arithmetic across signed inputs and publication boundaries."""

import operator

import pytest
import tn

from test_governed_application_session import POLICY

USE = tn.UseContext("hello", "greeting", "read")
REPORT = tn.UseContext("hello", "report", "publish")
TYPE = "hello.total"


def work_for(session):
    session.configure_receive(use=USE, decide=lambda ctx: ctx.writer == session.did)
    session.configure_release(
        use=REPORT, to="reports", object_type=TYPE,
        decide=lambda ctx: ctx.writer == session.did and ctx.data.object_type == TYPE,
    )
    return session.workflow(receive="greeting", release="report")


@pytest.fixture
def pair():
    with tn.Session(POLICY) as session:
        work = work_for(session)
        a = session.policy("hello.message")
        additional = POLICY.replace("Review.", "Record the report for review.")
        b = tn.Governance.from_markdown(session.did, additional, "second.md", "hello.message")
        left = work.receive(session.create({"value": 24, "private": 13}, a).forward())
        right = work.receive(session.create({"value": 15, "private": 4}, b).forward())
        assert a.policy_ref != b.policy_ref
        yield session, work, left, right


def test_total_preserves_both_contracts_and_sources(pair):
    _, work, left, right = pair
    total = left.value + right.value
    ids = [left.snapshot.id, right.snapshot.id]
    contracts = [left.governance.policy_ref, right.governance.policy_ref]
    assert [p.policy_ref for p in total.policies] == contracts
    assert [s.object_id for s in total.sources] == ids
    assert [len(x.history) for x in (left, right)] == [1, 1]
    for data, field in [(total, "value"), ({"total_cents": total}, "total_cents")]:
        reply = work.release(data)
        opened = work.receive(reply.forward())
        assert opened.inspect().groups == {"default": {field: 39}}
        assert [p.policy_ref for p in opened.policies] == contracts
        assert [s.object_id for s in opened.governance.sources] == ids
        assert not reply.carried
    assert left.get("private") == 13 and right.get("private") == 4


def test_sum_and_named_fields(pair):
    _, work, left, right = pair
    total = sum(item["value"] * 2 for item in (left, right, left))
    assert len(total.sources) == 2
    answer = work.release({"double": total, "difference": left.value - right.value})
    assert work.receive(answer).get() == {"double": 126, "difference": 9}
    assert type(left.get("value")) is int


def test_changed_input_requires_recalculation(pair):
    _, work, left, right = pair
    total = left.value + right.value
    right.set("value", 20)
    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(total)
    assert work.receive(work.release(left.value + right.value)).get("value") == 44


def test_uncarried_values_cannot_be_published_as_expressions(pair):
    _, work, left, right = pair
    total = left.value + right.value
    for convert in (int, float, bool, operator.index, hash):
        with pytest.raises(TypeError):
            convert(total)
    for data in (39, {}, {"amount": 39}, {"amount": total, "untracked": 8}):
        with pytest.raises(TypeError):
            work.release(data)
    with pytest.raises(TypeError):
        left.set("amount", total)
    with pytest.raises(TypeError):
        left.derive(TYPE, {"amount": total})
    unlinked = left.policy_output(TYPE, {"default": {"value": 1}})
    with pytest.raises(ValueError, match="signed source"):
        _ = unlinked.value


def test_publication_decisions_keep_their_authority(pair):
    session, work, left, right = pair
    left.restrict_destinations(["reports", "other"])
    right.restrict_destinations(["reports"])
    total = left.value + right.value
    with pytest.raises(tn.UseDenied):
        work.release(total, decide=lambda _: False)
    with pytest.raises(tn.UseDenied):
        session.release(total, use=REPORT, to="other", object_type=TYPE,
                        decide=lambda _: pytest.fail("ineligible destination"))
    output = session.release(total, purpose="report")
    assert work.receive(output).governance.allowed_destinations() == {"reports"}
    right.restrict_destinations(["reports"])
    left.restrict_destinations(["other"])
    with pytest.raises(ValueError, match="destination"):
        work.release(left.value + right.value)


def test_sessions_do_not_mix(pair):
    _, work, left, right = pair
    with tn.Session(POLICY) as other:
        foreign = work_for(other)
        extra = foreign.receive(other.create({"value": 3}, other.policy("hello.message")))
        value = extra.value
        with pytest.raises(TypeError, match="session"):
            _ = left.value + value
        with pytest.raises(TypeError, match="session"):
            foreign.release(right.value)
        with pytest.raises(TypeError, match="session"):
            work.release({"a": left.value, "b": value})
    with pytest.raises(tn.SessionClosed):
        _ = value + 1


def test_operators_and_reflected_constants(pair):
    _, work, left, right = pair
    x, y = left.value, right.value
    fields = {
        "plus": 1 + y, "subtract": 100 - x, "multiply": 2 * y, "difference": x - y,
        "divide": x / y, "reverse": 60 / y, "floor": x // y, "ratio": 96 // x,
        "mod": x % y, "remainder": 97 % x, "negative": -x, "magnitude": abs(-y),
    }
    assert work.receive(work.release(fields)).get() == {
        "plus": 16, "subtract": 76, "multiply": 30, "difference": 9,
        "divide": 1.6, "reverse": 4.0, "floor": 1, "ratio": 4,
        "mod": 9, "remainder": 1, "negative": -24, "magnitude": 15,
    }
    assert work.receive(work.release((x - y) * 0.5)).get("value") == 4.5
    assert work.receive(work.release(round(+x / 7, 2))).get("value") == 3.43
    assert work.receive(work.release(round(x / 7))).get("value") == 3
    with pytest.raises(ZeroDivisionError):
        _ = x / (y - y)
    with pytest.raises(OverflowError):
        _ = x * (2**63)
    with pytest.raises(ValueError):
        _ = x + float("inf")
    for invalid in (True, "24", None, []):
        with pytest.raises(TypeError):
            _ = x + invalid
    with pytest.raises(TypeError):
        _ = x == 24


def test_decision_cannot_change_an_operand(pair):
    _, work, left, right = pair
    total = left.value + right.value

    def change_terms(ctx):
        left.restrict_destinations(["internal"])
        return True

    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(total, decide=change_terms)
    with pytest.raises(tn.UseDenied):
        work.release(left.value + right.value)


def test_multiple_fields_from_one_object(pair):
    _, work, left, right = pair
    amount = left.value * left["private"]
    assert len(amount.sources) == 1
    assert work.receive(work.release(amount)).get("value") == 312
    reply = work.release({"first": left.value, "second": right.value})
    received = work.receive(reply)
    assert len(received.governance.sources) == len(received.policies) == 2
    assert received.get() == {"first": 24, "second": 15}
    with pytest.raises(ValueError, match="no field"):
        _ = received.value
    with pytest.raises(TypeError):
        left.set("total", [amount])
    left.set("value", True)
    with pytest.raises(TypeError):
        _ = left.value


def test_shared_subexpressions_and_long_sums(pair):
    _, work, left, right = pair
    term = left.value - right.value
    for _ in range(100):
        term = term - term
    assert len(term.sources) == 2
    assert work.receive(work.release(term)).get("value") == 0
    total = sum([left.value] * 20000)
    assert len(total.sources) == 1
    assert work.receive(work.release(total)).get("value") == 480000


def test_opposite_order_publications_share_readers(pair):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    _, work, left, right = pair
    ready = Barrier(2, timeout=5)

    def publish(a, b):
        def check(ctx):
            ready.wait()
            return [s.object_id for s in ctx.sources] == [a.snapshot.id, b.snapshot.id]
        return work.release(a.value + b.value, decide=check)

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = [pool.submit(publish, a, b) for a, b in ((left, right), (right, left))]
        for reply in replies:
            opened = work.receive(reply.result(timeout=10))
            assert opened.get("value") == 39
            assert len(opened.governance.sources) == len(opened.policies) == 2
