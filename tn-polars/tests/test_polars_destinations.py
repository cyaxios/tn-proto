"""Onward destinations are signed for a particular result of an admitted calculation."""

import polars as pl
import pytest
from . import test_tn_boundary as fixtures
from .test_tn_boundary import OPERATIONS
from .test_tn_boundary import setup as setup

from tn_polars import PolicyDenied


def release(setup, frame, to):
    output = frame.release_tn(use=setup.use, to=to, decide=lambda _: True)
    policy = setup.session.governance(output).governance
    return policy.allowed_destinations()


def test_compiled_destinations_depend_on_row_filters_and_expression(setup, monkeypatch):
    compile_policy = fixtures.build_opa_wasm
    audiences = {"board": "confidential", "press": "public", "operators": "internal"}

    def compile_for_audiences(*args, **options):
        return compile_policy(*args, audiences=audiences, **options)

    monkeypatch.setattr(fixtures, "build_opa_wasm", compile_for_audiences)
    item = setup.make(
        "freight", {"quantity": [7, 12], "price": [23, 34]}, real=True, operations=OPERATIONS
    )
    frame = setup.load(item)
    column = pl.col("quantity").sum()
    assert release(setup, frame.select(column), "board") == set(audiences)
    filtered = frame.filter(pl.col("price") > 26).select(column)
    assert release(setup, filtered, "board") == {"board"}
    with pytest.raises(PolicyDenied, match="row-selection"):
        release(setup, filtered, "press")
    invoice = frame.select((pl.col("quantity") * pl.col("price")).sum().alias("invoice"))
    assert release(setup, invoice, "board") == {"board"}


def test_callback_does_not_grant_additional_destinations(setup):
    item = setup.make("fixture", {"quantity": [42]})
    assert release(setup, setup.load(item), "review") == {"review"}
    assert [request["audience"] for request in item.evaluator.inputs
            if request["operation"] == "release"] == ["review"]


def test_alternative_audience_with_pending_actions_is_not_allowed(setup, monkeypatch):
    monkeypatch.setattr("tn_polars.build.REGO", """
package tn.polars

default decision := {"allow": true, "reason": "approved"}
decision := {"allow": true, "reason": "review first", "actions": [{"action": "review"}]} if {
    input.operation == "release"
    input.audience == "public"
}
""")
    item = setup.make("recheck", {"quantity": [1]}, real=True, operations=OPERATIONS)
    public = item.evaluator.decide({"operation": "release", "audience": "public"})
    assert public.allow and public.actions == ({"action": "review"},)
    assert release(setup, setup.load(item), "internal") == {"internal"}
