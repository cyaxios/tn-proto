"""The example's release decision checks the proposed fields before signing."""

from pathlib import Path

import pytest
import tn


@pytest.fixture
def portfolio(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import _portfolio
    with _portfolio.peers() as (sender, analyst, policy):
        work = analyst.workflow(receive="analysis", release="report")
        request = sender.create({"values_cents": [2400, 1500]}, policy)
        yield work, work.receive(request.forward()), _portfolio.TOTAL


def test_report_plan_refuses_raw_unlinked_and_extra_fields(portfolio):
    work, positions, kind = portfolio
    fields = {"total_cents": 3900}
    for candidate in (
        positions,
        positions.policy_output(kind, {"default": fields}),
        positions.derive(kind, {**fields, "values_cents": [2400, 1500]}),
        positions.derive(kind, {"total_cents": True}),
        positions.derive("portfolio.other", fields),
    ):
        with pytest.raises(tn.UseDenied):
            work.release(candidate)
    assert work.release(positions.derive(kind, fields)).object_type == kind
