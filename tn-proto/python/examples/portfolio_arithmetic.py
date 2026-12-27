"""Add two signed positions and send the total back for review."""

import tn
from _portfolio import POSITIONS, READ, RULES, TOTAL, peers


PENSION_RULES = """## portfolio.positions
### instruction
Combine the pension position with the fund balance in cents.
### use_for
Review of the consolidated balance.
### do_not_use_for
Distribution of account details.
### consequences
Reconcile the total with the ledger before distribution.
### on_violation_or_error
Withhold the report.
"""


def summarize(work: tn.Workflow, first: bytes, second: bytes) -> bytes:
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total_cents": total}))


def exchange(analyst: tn.Session, reviewer: tn.Session, ledger_cents: int) -> None:
    first = tn.Governance.from_markdown(analyst.did, RULES, "fund.md", POSITIONS)
    second = tn.Governance.from_markdown(reviewer.did, PENSION_RULES, "pension.md", POSITIONS)
    fund = analyst.create({"value": 2400, "account": "A"}, first)
    pension = reviewer.create({"value": 1500, "account": "B"}, second)
    expected = {fund.snapshot.id: first, pension.snapshot.id: second}

    def accept(ctx: tn.AdmissionContext) -> bool:
        policy = expected.get(ctx.object.id)
        return (
            policy is not None and ctx.writer == policy.governed_by
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
        )

    def review_copy(ctx: tn.ReleaseContext) -> bool:
        return (
            {s.object_id for s in ctx.sources} == set(expected)
            and set(ctx.data.groups) == {"default"}
            and set(ctx.data.groups["default"]) == {"total_cents"}
            and type(ctx.data.groups["default"]["total_cents"]) is int
        )

    analyst.configure_receive(
        use=tn.UseContext("portfolio", "consolidation", "sum"),
        groups=["default"], object_type=POSITIONS, decide=accept,
    )
    analyst.configure_release(
        use=tn.UseContext("portfolio", "draft", "submit_for_review"),
        to=reviewer.did, object_type=TOTAL, decide=review_copy,
    )
    work = analyst.workflow(receive="consolidation", release="draft")
    wire = summarize(work, fund.forward(), pension.forward())
    result = reviewer.receive(
        wire, use=READ, groups=["default"],
        decide=lambda ctx: ctx.writer == analyst.did and ctx.object_type == TOTAL
        and {s.object_id for s in ctx.sources} == set(expected)
        and {p.policy_ref for p in ctx.policies} == {first.policy_ref, second.policy_ref},
    )
    if result.get() != {"total_cents": ledger_cents}:
        raise ValueError("Report does not match the ledger")
    print(result.get("total_cents"), "cents reconciled")


if __name__ == "__main__":
    with peers() as (a, b, _):
        exchange(a, b, ledger_cents=3900)
        exchange(b, a, ledger_cents=3900)
