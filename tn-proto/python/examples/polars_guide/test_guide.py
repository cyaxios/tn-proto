"""Compare Polars results with the reports opened by the data publisher."""

import json

import pytest

pl = pytest.importorskip("polars")

from queries import average_weight, born_before_1990, by_decade, eligible_total
from queries import measurements, reports, tables, with_family

pytest.importorskip("tn_polars")
from tn_polars import PolicyDenied
from _catalog import signed_tables


@pytest.fixture(scope="module")
def guide():
    with signed_tables(tables()) as data:
        yield data


def read(guide, frame, *table_names):
    message = guide.publish(frame)
    assert set(message.group_names) == {"tn.agents", "result"}
    report = guide.read(message)
    assert report.snapshot.writer == guide.analyst.did != guide.publisher.did
    selections = [guide.selections[name] for name in table_names]
    assert {source.object_id for source in report.governance.sources} == {
        item.source_object_id for item in selections
    }
    assert len(report.dataset_bindings) == len(selections)
    for item in selections:
        assert item.binding in report.dataset_bindings
    revisions = {binding.revision_id for item in selections for binding in item.record.contracts}
    assert {p.revision_id for p in report.policies} == revisions
    result = report.get(group="result")
    assert set(result) == {"rows", "tn_polars_lineage"}
    lineage = result["tn_polars_lineage"]
    assert set(lineage["policy_revisions"]) == revisions
    assert len(lineage["decisions"]) == len(selections)
    return result["rows"], lineage


def test_same_functions_as_plain_polars(guide):
    original = reports(**tables())
    governed = reports(**guide.tables)
    assert governed.keys() == original.keys()
    for name, frame in governed.items():
        report = guide.read(guide.publish(frame))
        assert report.get("rows", group="result") == json.loads(original[name].write_json())


def test_height_and_weight_are_the_only_bmi_inputs(guide):
    rows, lineage = read(guide, measurements(guide.tables["people"]), "people")
    source = guide.selections["people"].source_object_id
    assert rows[0]["bmi"] == pytest.approx(57.9 / 1.56**2)
    assert set(lineage["columns"]["bmi"]) == {source + "::height", source + "::weight"}
    assert lineage["row_selection_sources"] == []


def test_birthdate_affects_the_mean_even_after_projection(guide):
    people = guide.tables["people"]
    all_people = guide.publish(average_weight(people))
    assert guide.read(all_people).get("rows", group="result") == [{"avg_weight": 66.78}]
    assert set(guide.read(all_people).governance.allowed_destinations()) == {"internal", "public"}
    older = average_weight(born_before_1990(people))
    rows, lineage = read(guide, older, "people")
    assert guide.read(guide.publish(older)).governance.allowed_destinations() == {"internal"}
    source = guide.selections["people"].source_object_id
    assert rows == [{"avg_weight": 69.73}]
    assert lineage["columns"] == {"avg_weight": [source + "::weight"]}
    assert lineage["row_selection_sources"] == [source + "::birthdate"]
    with pytest.raises(PolicyDenied, match="row-selection source"):
        guide.publish(older, to="public")


def test_group_membership_and_order(guide):
    rows, lineage = read(guide, by_decade(guide.tables["people"]), "people")
    assert rows == [
        {"decade": 1990, "sample_size": 1, "avg_weight": 57.9, "tallest": 1.56},
        {"decade": 1980, "sample_size": 3, "avg_weight": 69.73, "tallest": 1.77},
    ]
    assert lineage["row_selection_sources"] == [guide.selections["people"].source_object_id + "::birthdate"]


def test_join_keys_survive_projection(guide):
    joined = with_family(guide.tables["people"], guide.tables["family"])
    rows, lineage = read(guide, joined.select("siblings"), "people", "family")
    assert [row["siblings"] for row in rows] == [3, 1, 4, 2]
    assert set(lineage["row_selection_sources"]) == {
        guide.selections[table].source_object_id + "::name" for table in ("people", "family")
    }


@pytest.mark.parametrize("flags,expected", [([False, True], 2400), ([False, False], 0), ([True, None], 1500), ([True, True], 3900)])
def test_balance_and_eligibility_have_separate_policies(flags, expected):
    data = tables()
    eligibility = data["eligibility"].with_columns(pl.Series("eligible", flags))
    with signed_tables({"balances": data["balances"], "eligibility": eligibility}) as book:
        result = eligible_total(**book.tables)
        rows, lineage = read(book, result, "balances", "eligibility")
        balances = book.selections["balances"].source_object_id
        flags_id = book.selections["eligibility"].source_object_id
        assert rows == [{"total_cents": expected}]
        assert lineage["columns"] == {"total_cents": [balances + "::balance"]}
        assert set(lineage["row_selection_sources"]) == {
            flags_id + "::eligible", flags_id + "::account", balances + "::account",
        }
