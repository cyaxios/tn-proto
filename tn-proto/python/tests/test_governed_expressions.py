"""Ordinary Python text, sequences and record edits with signed sources."""

import json
import math
import operator
import statistics

import pytest
import tn

from test_governed_filters import assert_sources, ledger as ledger
from test_governed_numbers import POLICY, work_for


def test_text_transformations_combine_signed_fields(ledger):
    _, work, issue = ledger
    first = issue("first", caption="  Renée ")
    last = issue("last", caption="O'Neil")
    separator = issue("separator", token=" / ")
    label = first.caption.strip().upper() + separator.token + last.caption.casefold()
    assert isinstance(label, tn.GovernedString)
    assert [s.object_id for s in label.sources] == [r.snapshot.id for r in (first, separator, last)]
    assert [p.policy_ref for p in label.policies] == [r.governance.policy_ref for r in (first, separator, last)]
    assert label.dataset_bindings == []
    label = "Name " + label
    label += "!"
    assert_sources(work, work.release(label), [first, last, separator], value="Name RENÉE / o'neil!")
    assert first.get("caption") == "  Renée "
    separator.restrict_destinations(["private"])
    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(label)
    with pytest.raises(tn.UseDenied):
        work.release(first.caption + separator.token + last.caption)


def test_signed_indices_replacements_and_numeric_results(ledger):
    _, work, issue = ledger
    record = issue("record", label="Áccount-99")
    length = issue("length", size=3)
    original = issue("original", term="9")
    replacement = issue("replacement", term="X")
    token = record.label.replace(original.term, replacement.term)
    prefix = token[:length.size]
    fields = {
        "prefix": prefix,
        "letter": token[length.size],
        "suffix": token[:-length.size:-1],
        "offset": token.find(replacement.term) + 1,
        "count": token.count(replacement.term),
        "copies": 2 * prefix,
        "many": prefix * length.size,
    }
    assert_sources(
        work, work.release(fields), [record, length, original, replacement],
        prefix="Ácc", letter="o", suffix="XX", offset=9, count=2, copies="ÁccÁcc", many="ÁccÁccÁcc",
    )
    assert_sources(work, work.release(record.label[length.size]), [record, length], value="o")
    with pytest.raises(IndexError):
        _ = record.label[100]


def test_text_is_opaque_outside_the_tracked_call(ledger):
    session, work, issue = ledger
    record = issue("customer", value="secret")
    text = record.value
    assert repr(text) == str(text) == "GovernedString(...)"
    for operation in (bool, len, hash, json.dumps, lambda t: f"{t}", lambda t: t == "secret",
                      lambda t: "x" in t, lambda t: "".join([t])):
        with pytest.raises(TypeError):
            operation(text)
    with pytest.raises(TypeError):
        work.release("secret")
    with pytest.raises(TypeError):
        work.release({"caption": text, "untracked": "other"})
    with pytest.raises(TypeError):
        record.set("text", text)
    assert_sources(work, session.release(text.upper(), purpose="report"), [record], value="SECRET")


def test_captured_values_observe_condition_formatting_and_conversion(ledger):
    _, work, issue = ledger
    label = issue("heading", caption="Balance")
    balance = issue("balance", cents=1299)
    step = issue("step", size=2)
    title, cents, size = label.caption, balance.cents, step.size

    def render():
        if title == "Balance" and "a" in title and len(title) == 7:
            return {
                "line": f"{title:>9} {cents / 100:.2f}",
                "length": len(range(0, 6, size)),
                "text": str(title) + str(cents),
                "numbers": [int(cents), float(cents), operator.index(size)],
            }
        return {"line": "open"}

    assert_sources(
        work, work.release(render), [label, balance, step], line="  Balance 12.99",
        length=3, text="Balance1299", numbers=[1299, 1299.0, 2],
    )
    for conversion in (int, float, operator.index, lambda n: f"{n}"):
        with pytest.raises(TypeError):
            conversion(cents)


def test_local_mutations_and_native_library_calls_keep_all_sources(ledger):
    _, work, issue = ledger
    names = issue("names", labels=["  CASH ", " Bond ", "CASH"])
    prices = issue("prices", daily=[9, 1, 4])
    flags = issue("flags", metadata={"enabled": True, "info": {"days": None}})
    extra = issue("extra", rate=2)

    def calculate():
        labels = names.labels
        labels.append("Stock")
        labels[1:2] = [" equity "]
        unique = sorted({label.strip().lower() for label in labels})
        days = prices.daily
        days.sort()
        days += [extra.rate]
        metadata = flags.metadata
        metadata["info"].update(days=len(days))
        metadata |= {"summary": " / ".join(unique)}
        return {
            "metadata": metadata,
            "prices": days,
            "median": statistics.median(days),
            "root": math.sqrt(max(days)),
            "ready": all(days) and metadata["enabled"] is True,
            "absent": None,
        }

    assert_sources(
        work, work.release(calculate), [names, prices, flags, extra],
        metadata={"enabled": True, "info": {"days": 4}, "summary": "cash / equity / stock"},
        prices=[1, 4, 9, 2], median=3.0, root=3.0, ready=True, absent=None,
    )
    assert names.get("labels") == ["  CASH ", " Bond ", "CASH"]
    assert prices.get("daily") == [9, 1, 4]
    assert flags.get("metadata")["info"]["days"] is None
    with pytest.raises(TypeError):
        _ = prices.daily


def test_selection_and_sorting_keep_discarded_rows_and_exclude_unread_fields(ledger):
    _, work, issue = ledger
    first = issue("first", status=" active ", price=12)
    second = issue("second", status="closed", price=8)
    last = issue("last", status="ACTIVE", price=9)
    ceiling = issue("limit", price=11)
    unused = issue("unused", caption="unused")

    def summary(rows):
        active = [r.price for r in rows if r.status.strip().casefold() == "active"]
        return {"top": sorted(active, reverse=True)[:1],
                "mean": statistics.fmean(active),
                "label": "review" if max(active) > ceiling.price else unused.caption}

    rows = [first, second, last]
    assert_sources(work, work.release(summary, rows), rows + [ceiling], top=[12], mean=10.5, label="review")
    second.restrict_destinations(["private"])
    with pytest.raises(tn.UseDenied):
        work.release(summary, rows)


def test_nested_signed_results_accept_only_governed_leaves_without_a_calculation(ledger):
    _, work, issue = ledger
    amount = issue("amount", value=23)
    weight = issue("weight", value=7)
    label = issue("label", title="Net")
    pair = divmod(amount.value, weight.value)
    assert_sources(work, work.release(pair), [amount, weight], value=[3, 2])
    result = {"rows": [{"label": label.title, "parts": pair}]}
    assert_sources(work, work.release(result), [label, amount, weight], rows=[{"label": "Net", "parts": [3, 2]}])
    with pytest.raises(TypeError):
        work.release({"rows": [label.title, {"amount": 23}]})
    with pytest.raises(TypeError):
        work.release(lambda: {"rows": [23]})
    with pytest.raises(TypeError):
        work.release(lambda: {3: amount.value})
    cyclic = [label.title]
    cyclic.append(cyclic)
    with pytest.raises(ValueError, match="nesting"):
        work.release(cyclic)


def test_captured_text_rejects_foreign_session_and_stale_input(ledger):
    _, work, issue = ledger
    heading = issue("title", caption="Title")
    text = heading.caption
    with tn.Session(POLICY) as other:
        reader = work_for(other)
        remote = reader.receive(other.create({"caption": "test"}, other.policy("hello.message")))
        with pytest.raises(TypeError, match="session"):
            _ = text + remote.caption
        with pytest.raises(TypeError, match="session"):
            work.release({"report": [text, remote.caption]})
    with pytest.raises(tn.SessionClosed):
        _ = remote.caption
    heading.set("caption", "edited")
    with pytest.raises(tn.GovernedError, match="changed"):
        work.release(text.upper())


def test_text_repetition_carries_the_count_on_either_side(ledger):
    _, work, issue = ledger
    row = issue("text", value="ab")
    repeats = issue("repetitions", value=3)
    for result in [repeats.value * row.value, row.value * repeats.value]:
        assert_sources(work, work.release(result), [repeats, row], value="ababab")
    for result in ["ab" * repeats.value, repeats.value * "ab"]:
        assert_sources(work, work.release(result), [repeats], value="ababab")


def test_integer_checks_remain_active_inside_a_tracked_function(ledger):
    _, work, issue = ledger
    number = issue("base", value=3)
    exponent = issue("exponent", value=64)

    def within_limits():
        try:
            return number.value ** exponent.value
        except OverflowError:
            return "overflow"

    assert_sources(work, work.release(within_limits), [number, exponent], value="overflow")


def test_expanded_inputs_are_bounded_before_release(ledger):
    _, work, issue = ledger
    row = issue("text", value="abc")
    size = issue("size", value=70_000_000)
    with pytest.raises(OverflowError):
        _ = row.value * size.value
    with pytest.raises(OverflowError):
        _ = row.value.ljust(size.value)
    with pytest.raises(TypeError):
        work.release({"label": row.value, "empty": []})
    text = row.value * 1024
    nested = [text]
    for _ in range(20):
        nested = [nested, nested]
    with pytest.raises(ValueError, match="budget"):
        work.release(nested, decide=lambda _: pytest.fail("unexpected decision"))


def test_captured_text_methods_check_all_operands(ledger):
    _, work, issue = ledger
    text = issue("text", value="A,b,c")
    prefix = issue("prefix", value="A")
    separator = issue("separator", value=",")
    original, first, delimiter = text.value, prefix.value, separator.value

    def parts():
        return original.split(delimiter) if original.startswith(first) else []

    assert_sources(work, work.release(parts), [text, prefix, separator], value=["A", "b", "c"])
    with pytest.raises(TypeError):
        original.startswith(first)
    with pytest.raises(TypeError):
        original.split(delimiter)
