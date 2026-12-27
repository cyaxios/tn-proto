import math
import operator

import pytest
import tn

from test_governed_filters import assert_sources, ledger as ledger
from test_governed_numbers import POLICY, work_for


def check_number(work, number, expected, *records):
    assert isinstance(number, tn.GovernedNumber)
    assert sorted(s.object_id for s in number.sources) == sorted(r.snapshot.id for r in records)
    assert sorted(p.policy_ref for p in number.policies) == sorted(r.governance.policy_ref for r in records)
    assert_sources(work, work.release(number), records, value=expected)


def test_power_includes_the_exponent_and_modulus(ledger):
    _, work, issue = ledger
    base = issue("base", value=5)
    exponent = issue("exponent", value=3)
    modulus = issue("modulus", value=7)
    check_number(work, base.value ** exponent.value, 125, base, exponent)
    check_number(work, 2 ** exponent.value, 8, exponent)
    check_number(work, base.value ** -1, 0.2, base)
    check_number(work, pow(base.value, exponent.value, modulus.value), 6, base, exponent, modulus)
    modulus.restrict_destinations(["private"])
    with pytest.raises(tn.UseDenied):
        work.release(pow(base.value, 3, modulus.value))


@pytest.mark.parametrize("operation", [operator.and_, operator.or_, operator.xor, operator.lshift, operator.rshift])
def test_mask_and_shift_in_both_directions(ledger, operation):
    _, work, issue = ledger
    flags = issue("flags", value=13)
    mask = issue("mask", value=3)
    expected = operation(13, 3)
    check_number(work, operation(flags.value, mask.value), expected, flags, mask)
    check_number(work, operation(flags.value, 3), expected, flags)
    check_number(work, operation(13, mask.value), expected, mask)


def test_integer_methods_and_inversion(ledger):
    _, work, issue = ledger
    flags = issue("flags", value=13)
    check_number(work, ~flags.value, -14, flags)
    check_number(work, flags.value.bit_count(), 3, flags)
    check_number(work, flags.value.bit_length(), 4, flags)
    numerator, denominator = flags.value.as_integer_ratio()
    check_number(work, numerator, 13, flags)
    check_number(work, denominator, 1, flags)
    check_number(work, flags.value.numerator, 13, flags)
    check_number(work, flags.value.denominator, 1, flags)


def test_each_part_of_a_division_keeps_all_dependencies(ledger):
    _, work, issue = ledger
    quantity = issue("quantity", value=23)
    package = issue("package", value=6)
    count, remainder = divmod(quantity.value, package.value)
    check_number(work, count, 3, quantity, package)
    check_number(work, remainder, 5, quantity, package)
    first, second = divmod(-23, package.value)
    check_number(work, first, -4, package)
    check_number(work, second, 1, package)


def test_rounding_and_ratios_preserve_signed_fraction_inputs(ledger):
    _, work, issue = ledger
    net = issue("net", value=-5)
    periods = issue("periods", value=4)
    average = net.value / periods.value
    check_number(work, math.floor(average), -2, net, periods)
    check_number(work, math.ceil(average), -1, net, periods)
    check_number(work, math.trunc(average), -1, net, periods)
    numerator, denominator = average.as_integer_ratio()
    check_number(work, numerator, -5, net, periods)
    check_number(work, denominator, 4, net, periods)


def test_signed_precision_and_numeric_properties(ledger):
    _, work, issue = ledger
    total = issue("total", value=17.125)
    precision = issue("precision", value=2)
    amount = round(total.value, precision.value)
    check_number(work, amount, 17.12, total, precision)
    check_number(work, amount.real, 17.12, total, precision)
    check_number(work, amount.imag, 0.0, total, precision)
    check_number(work, amount.conjugate(), 17.12, total, precision)
    result = work.release(lambda: amount.is_integer())
    assert_sources(work, result, [total, precision], value=False)


def test_augmented_assignment_keeps_existing_values_and_records_unchanged(ledger):
    _, work, issue = ledger
    flags = issue("flags", value=12)
    delta = issue("delta", value=2)
    revisions = flags.revision, delta.revision
    original = enabled = flags.value
    enabled |= delta.value
    enabled &= 15
    enabled ^= 1
    enabled >>= 2
    enabled <<= 1
    enabled **= 2
    check_number(work, enabled, 36, flags, delta)
    check_number(work, original, 12, flags)
    assert (flags.revision, delta.revision) == revisions
    assert flags.get("value") == 12 and delta.get("value") == 2


def test_integer_range_and_python_operator_errors(ledger):
    _, work, issue = ledger
    one = issue("one", value=1)
    two = issue("two", value=2)
    check_number(work, one.value << 63, 1 << 63, one)
    check_number(work, two.value ** 63, 2 ** 63, two)
    with pytest.raises(OverflowError):
        _ = one.value << 64
    with pytest.raises(OverflowError):
        _ = two.value ** 64
    with pytest.raises(OverflowError):
        (two.value ** -80).as_integer_ratio()
    with pytest.raises(ValueError):
        _ = one.value >> -1
    with pytest.raises(ValueError):
        pow(two.value, 3, 0)
    with pytest.raises(TypeError):
        _ = (one.value / 2) & two.value
    with pytest.raises(TypeError):
        _ = one.value | True
    with pytest.raises(ZeroDivisionError):
        divmod(two.value, one.value - 1)


def test_changed_shift_and_foreign_modulus_cannot_be_published(ledger):
    _, work, issue = ledger
    flags = issue("flags", value=9)
    offset = issue("offset", value=1)
    result = flags.value >> offset.value
    offset.set("value", 2)
    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(result)
    with tn.Session(POLICY) as other:
        reader = work_for(other)
        foreign = reader.receive(other.create({"value": 5}, other.policy("hello.message")))
        with pytest.raises(TypeError, match="session"):
            pow(flags.value, 2, foreign.value)
        with pytest.raises(TypeError, match="session"):
            divmod(flags.value, foreign.value)


@pytest.mark.parametrize("select,expected", [(min, 9), (max, 26), (lambda xs: sorted(xs)[1], 12)])
def test_selection_keeps_all_compared_numbers(ledger, select, expected):
    _, work, issue = ledger
    rows = [issue(name, value=n) for name, n in (("a", 12), ("b", 26), ("c", 9))]
    amounts = [row.value for row in rows]
    assert_sources(work, work.release(select, amounts), rows, value=expected)


def test_masked_comprehension_keeps_even_excluded_flags(ledger):
    _, work, issue = ledger
    eligible = issue("eligible", value=5)
    excluded = issue("excluded", value=2)
    amount = issue("balance", value=11)
    unused = issue("other balance", value=99)
    rows = [(eligible.value, amount.value), (excluded.value, unused.value)]

    def eligible_amounts(accounts):
        balances = [balance for flags, balance in accounts if flags & 1]
        return max(balances)

    result = work.release(eligible_amounts, rows)
    assert_sources(work, result, [eligible, excluded, amount], value=11)


def test_handled_arithmetic_error_keeps_previously_captured_operands(ledger):
    _, work, issue = ledger
    amount = issue("balance", value=31)
    divisor = issue("divisor", value=0)
    terms = amount.value, divisor.value

    def split(total, count):
        try:
            quotient, _ = divmod(total, count)
            return quotient
        except ZeroDivisionError:
            return 0

    assert_sources(work, work.release(split, *terms), [amount, divisor], value=0)
    divisor.set("value", 3)
    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(split, *terms)
