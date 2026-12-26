"""Combine separately signed portfolios when each input has an expected writer.

Use explicit decisions when the request determines who may supply each input.
List every additional input in derive so its contract and source travel with the sum.
"""

import tn
from _portfolio import CALCULATE, POSITIONS, PUBLISH, TOTAL, peers, total_cents


def read_positions(
    session: tn.Session, wire: bytes, writer: str, policy: tn.Governance,
) -> tn.DataObject:
    def accept(ctx: tn.AdmissionContext) -> bool:
        return (
            ctx.writer == writer and ctx.use_context == CALCULATE and ctx.object_type == POSITIONS
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
        )

    return session.receive(wire, use=CALCULATE, groups=["default"], decide=accept)


def combine(
    left: tn.DataObject, right: tn.DataObject, policy: tn.Governance,
) -> tn.GovernedObject:
    total = total_cents(left) + total_cents(right)
    report = left.derive(TOTAL, {"total_cents": total}, inputs=[right])
    expected = {left.snapshot.id, right.snapshot.id}

    def approve(ctx: tn.ReleaseContext) -> bool:
        return (
            ctx.use_context == PUBLISH and ctx.destination == "reporting"
            and ctx.object_type == TOTAL and len(expected) == 2
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
            and {source.object_id for source in ctx.sources} == expected
            and ctx.data.groups == {"default": {"total_cents": total}}
        )

    return report.release(use=PUBLISH, to="reporting", decide=approve)


def example_report(first: tn.Session, second: tn.Session, policy: tn.Governance) -> tn.GovernedObject:
    a = first.create({"values_cents": [2400, 1500]}, policy)
    b = second.create({"values_cents": [900]}, policy)
    left = read_positions(first, a.forward(), first.did, policy)
    right = read_positions(first, b.forward(), second.did, policy)
    publication = combine(left, right, policy)
    sources = first.governance(publication).governance.sources
    assert {source.object_id for source in sources} == {a.snapshot.id, b.snapshot.id}
    return publication


if __name__ == "__main__":
    with peers() as (first, second, policy):
        print(example_report(first, second, policy).id)
