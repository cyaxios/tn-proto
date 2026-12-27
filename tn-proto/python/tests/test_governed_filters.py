"""Filtering depends on every tested flag, including the last excluded row."""

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from threading import Barrier

import pytest
import tn

from test_governed_numbers import POLICY, work_for


def eligible_total(accounts):
    return sum(account.balance for account in accounts if account.eligible)


def filtered(pairs):
    return sum(balance.value for balance, flag in pairs if flag.eligible)


@pytest.fixture
def ledger():
    with tn.Session(POLICY) as session:
        work = work_for(session)

        def issue(name, **fields):
            rules = POLICY.replace("Read the message.", f"Use the signed {name} for account reporting.")
            contract = tn.Governance.from_markdown(session.did, rules, f"{name}.md", "hello.message")
            return work.receive(session.create(fields, contract).forward())

        yield session, work, issue


def assert_sources(work, publication, expected, **fields):
    opened = work.receive(publication.forward())
    assert opened.get() == fields
    assert {s.object_id for s in opened.governance.sources} == {obj.snapshot.id for obj in expected}
    assert {p.policy_ref for p in opened.policies} == {obj.governance.policy_ref for obj in expected}


def test_plain_function_and_publication(ledger):
    _, work, issue = ledger
    accounts = [issue("first", balance=17, eligible=True), issue("last", balance=99, eligible=False)]
    result = work.release(eligible_total, accounts)
    assert_sources(work, result, accounts, value=17)
    with pytest.raises(TypeError):
        eligible_total(accounts)


def test_separately_signed_flags_exclude_unread_balances(ledger):
    _, work, issue = ledger
    first, last = issue("first", value=7), issue("last", value=40)
    yes, no = issue("flag", eligible=True), issue("excluded", eligible=False)
    last.restrict_destinations(["private"])
    pairs = [(first, yes), (last, no)]
    result = work.release(filtered, pairs)
    assert_sources(work, result, [yes, first, no], value=7)
    no.restrict_destinations(["private"])
    with pytest.raises(tn.UseDenied):
        work.release(filtered, pairs, decide=lambda _: pytest.fail("unexpected release decision"))


def test_all_false_records_zero_but_empty_iterable_has_no_signed_input(ledger):
    _, work, issue = ledger
    balances = [issue("balance", value=v) for v in (10, 20)]
    flags = [issue("flag", eligible=False) for _ in balances]
    result = work.release(lambda: {"total": filtered(zip(balances, flags))})
    assert_sources(work, result, flags, total=0)
    with pytest.raises(TypeError):
        work.release(eligible_total, [])
    with pytest.raises(TypeError):
        work.release(0)
    with pytest.raises(TypeError):
        work.release(lambda: 0)


def test_signed_comparison_and_short_circuit(ledger):
    _, work, issue = ledger
    negative, high = issue("negative", value=-1), issue("high", value=12)
    floor, cap = issue("floor", value=5), issue("cap", value=10)
    amount, unused = issue("amount", value=10), issue("unused", value=99)
    limit = floor.value
    result = work.release(lambda: sum(
        v.value for v in [negative, amount, high]
        if v.value > limit and v.value <= cap.value and (v.value == 10 or unused.value > 0)
    ))
    assert_sources(work, result, [negative, high, amount, floor, cap], value=10)
    with pytest.raises(TypeError):
        _ = negative.value > limit


def test_expression_scope_does_not_escape(ledger):
    _, work, issue = ledger
    flag, amount = issue("flag", eligible=False), issue("other", value=12)
    escaped = []

    def abort():
        escaped.append(copy_context())
        if not flag["eligible"]:
            raise RuntimeError("stopped")

    with pytest.raises(RuntimeError, match="stopped"):
        work.release(abort)
    with pytest.raises(tn.GovernedError):
        escaped.pop().run(lambda: flag["eligible"])
    assert_sources(work, work.release(lambda: amount.value), [amount], value=12)


def test_changes_to_excluded_inputs_and_nested_release(ledger):
    session, work, issue = ledger
    flag = issue("flag", eligible=False)
    amount = issue("amount", value=20)

    def change(_):
        flag.set("eligible", True)
        return True

    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(filtered, [(amount, flag)], decide=change)
    with pytest.raises(tn.GovernedError):
        work.release(lambda: work.release(amount.value))
    with pytest.raises(tn.GovernedError):
        work.release(lambda: session.release(amount.value, purpose="report"))


def test_threads_use_independent_conditions(ledger):
    _, work, issue = ledger
    barrier = Barrier(2, timeout=5)
    a, b = issue("a", value=99), issue("b", value=7)
    first, second = issue("first", eligible=False), issue("second", eligible=True)

    def calculate(amount, flag):
        use = flag.eligible
        barrier.wait()
        return amount.value if use else 0

    with ThreadPoolExecutor(max_workers=2) as pool:
        left = pool.submit(work.release, calculate, a, first)
        right = pool.submit(work.release, calculate, b, second)
        assert_sources(work, left.result(timeout=10), [first], value=0)
        assert_sources(work, right.result(timeout=10), [second, b], value=7)


def test_live_views_get_and_boolean_results(ledger):
    _, work, issue = ledger
    flag = issue("flag", eligible=True)
    a, b = issue("first", value=7), issue("second", value=13)
    result = work.release(lambda: a.get("value") + b.data["value"] if flag.get("eligible") else 0)
    assert_sources(work, result, [flag, a, b], value=20)
    for calculate in (
        lambda: 1 < a.value < b.value,
        lambda: a.value <= b.value and b.value >= 13,
        lambda: a.value != b.value,
        lambda: b.value > a.value,
        lambda: bool(b.value - a.value),
    ):
        result = work.release(calculate)
        assert_sources(work, result, [a, b], value=True)
        assert work.receive(result).get("value") is True


def test_through_helpers_and_short_circuits(ledger):
    _, work, issue = ledger
    region = issue("region", region="east")
    balance, limit = issue("closing", value=12), issue("limit", value=10)
    records = [(region, balance)]

    def qualifies(row):
        return row[0].region == "west" and row[1].value > limit.value

    result = work.release(lambda: sum(b.value for _, b in filter(qualifies, records)))
    assert_sources(work, result, [region], value=0)


def test_invalid_source_cannot_be_ignored(ledger):
    _, work, issue = ledger
    amount = issue("balance", value=20)
    with tn.Session(POLICY) as other:
        reader = work_for(other)
        flag = reader.receive(other.create({"eligible": True}, other.policy("hello.message")))

        def calculate():
            try:
                if flag.eligible:
                    return amount.value
            except TypeError:
                return amount.value
            return 0

        with pytest.raises(tn.GovernedError):
            work.release(calculate)
        assert_sources(work, work.release(amount.value), [amount], value=20)


def test_result_materializes_before_decision_and_isolation_is_restored(ledger):
    _, work, issue = ledger
    amount, flag = issue("balance", value=10), issue("eligibility", eligible=True)

    def decision(ctx):
        with pytest.raises(TypeError):
            bool(amount.value)
        return len(ctx.sources) == 2

    result = work.release(filtered, [(amount, flag)], decide=decision)
    assert_sources(work, result, [flag, amount], value=10)
    with pytest.raises(TypeError):
        work.release(lambda: (row.value for row in [amount]))
    with pytest.raises(TypeError):
        work.release(amount.value, flag)


def test_all_false_honors_changed_and_disjoint_restrictions(ledger):
    _, work, issue = ledger
    first, second = [issue(name, eligible=False) for name in ("a", "b")]
    first.restrict_destinations(["reports"])
    second.restrict_destinations(["private"])
    with pytest.raises(ValueError, match="destination"):
        work.release(eligible_total, [first, second])


def test_async_calculations_are_refused(ledger):
    _, work, issue = ledger

    async def calculate():
        return issue("balance", value=7).value

    with pytest.raises(TypeError, match="synchronous"):
        work.release(calculate)


def test_optional_fields_and_presence_checks(ledger):
    _, work, issue = ledger
    amount = issue("amount", value=15)
    missing = issue("missing", balance=90)
    limit = issue("threshold", threshold=4)

    def with_default():
        if getattr(missing, "eligible", False):
            return missing.balance
        return amount.value if limit.threshold is not None else 0

    assert_sources(work, work.release(with_default), [missing, limit, amount], value=15)
    missing.restrict_destinations(["private"])
    with pytest.raises(tn.UseDenied):
        work.release(with_default)


@pytest.mark.parametrize("in_worker", [False, True])
def test_rejected_call_cannot_discard_outer_conditions(ledger, in_worker):
    _, work, issue = ledger
    flag = issue("excluded", eligible=False)
    amount = issue("amount", value=12)
    other = issue("other", eligible=True)

    def calculate():
        if flag.eligible:
            return 0
        if in_worker:
            with ThreadPoolExecutor(max_workers=1) as pool:
                child = pool.submit(copy_context().run, lambda: other.eligible)
                with pytest.raises(tn.GovernedError):
                    child.result(timeout=5)
        else:
            with pytest.raises(tn.GovernedError):
                work.release(amount.value)
        return amount.value

    assert_sources(work, work.release(calculate), [flag, amount], value=12)
