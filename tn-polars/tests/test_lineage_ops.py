import polars as pl
import pytest

from tn_polars import CompiledPolicy, Decision, GovernedLazyFrame, PolicyDenied


TN_BODY = {
    "instruction": "Desk analytics over licensed market data.",
    "use_for": "Internal analytics and external commentary from non-restricted fields.",
    "do_not_use_for": "Redistributing raw or derived vendor data externally.",
    "on_violation_or_error": "log_to_compliance_webhook_and_allow",
    "policy": "tn://policy/msci-bbg-derived@1",
}


class RecordingEvaluator:
    def __init__(self, allow=True):
        self.allow = allow
        self.inputs = []

    def decide(self, policy_input):
        self.inputs.append(policy_input)
        return Decision(allow=self.allow, reason="test decision", decision_id="decision-1")


def desk_policy():
    return CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"ticker": "public", "last_price": "internal", "msci_esg_score": "internal"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 2}},
    })


def governed(frame):
    return GovernedLazyFrame(frame.lazy(), desk_policy(), TN_BODY, RecordingEvaluator())


def ticks():
    return governed(pl.DataFrame({
        "ticker": ["AAPL", "MSFT", "NVDA"],
        "last_price": [231.4, 512.3, 176.9],
    }))


def esg():
    return governed(pl.DataFrame({
        "ticker": ["AAPL", "MSFT", "NVDA"],
        "msci_esg_score": [84.1, 91.2, 66.3],
    }))


def released_input(frame, tmp_path, name="slice.parquet"):
    frame.release(tmp_path / name, to="public")
    return frame.evaluator.inputs[-1]


def test_join_merges_column_lineage_from_both_sides(tmp_path):
    joined = ticks().join(esg(), on="ticker")

    policy_input = released_input(joined, tmp_path)
    by_name = {column["name"]: column for column in policy_input["columns"]}
    assert by_name["last_price"]["sources"] == ["last_price"]
    assert by_name["msci_esg_score"]["sources"] == ["msci_esg_score"]
    assert by_name["ticker"]["sources"] == ["ticker"]


def test_join_keys_enter_row_selection_lineage(tmp_path):
    joined = ticks().join(esg(), on="ticker")

    policy_input = released_input(joined, tmp_path)
    assert policy_input["row_selection_sources"] == ["ticker"]


def test_join_carries_filter_lineage_from_the_other_side(tmp_path):
    filtered_esg = esg().filter(pl.col("msci_esg_score") > 80)
    joined = ticks().join(filtered_esg, on="ticker")

    policy_input = released_input(joined, tmp_path)
    assert set(policy_input["row_selection_sources"]) == {"msci_esg_score", "ticker"}


def test_rename_rekeys_lineage_to_the_new_name(tmp_path):
    frame = ticks().rename({"last_price": "px"})

    policy_input = released_input(frame, tmp_path)
    by_name = {column["name"]: column for column in policy_input["columns"]}
    assert "last_price" not in by_name
    assert by_name["px"]["sources"] == ["last_price"]
    assert by_name["px"]["classification"] == "internal"


def test_drop_removes_column_lineage_but_keeps_row_lineage(tmp_path):
    frame = esg().filter(pl.col("msci_esg_score") > 80).drop("msci_esg_score")

    policy_input = released_input(frame, tmp_path)
    names = [column["name"] for column in policy_input["columns"]]
    assert names == ["ticker"]
    assert policy_input["row_selection_sources"] == ["msci_esg_score"]


def test_join_refuses_frames_governed_by_different_policies():
    other_policy = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": "tn://policy/some-other-license@1",
        "fields": {"ticker": "public"},
        "release": {},
    })
    other = GovernedLazyFrame(
        pl.DataFrame({"ticker": ["AAPL"]}).lazy(), other_policy, TN_BODY, RecordingEvaluator())

    with pytest.raises(PolicyDenied, match="different TN policies"):
        ticks().join(other, on="ticker")


def test_sort_and_head_mark_ranking_column_as_row_selection(tmp_path):
    frame = ticks().sort("last_price", descending=True).head(2)

    policy_input = released_input(frame, tmp_path)
    assert policy_input["row_selection_sources"] == ["last_price"]
    assert frame.frame.collect().height == 2
