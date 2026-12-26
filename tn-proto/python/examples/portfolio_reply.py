"""Return a signed total to the caller without sending the positions back.

Use a Workflow when the application has already configured the input purpose,
output type and destination. Bind it once and reuse it across requests.
"""

import tn
from _portfolio import READ, TOTAL, peers, total_cents


def handle(work: tn.Workflow, wire: bytes) -> bytes:
    positions = work.receive(wire)
    total = total_cents(positions)
    report = positions.derive(TOTAL, {"total_cents": total})

    def matches_request(ctx: tn.ReleaseContext) -> bool:
        return (
            len(ctx.sources) == 1 and ctx.sources[0].references(positions.snapshot)
            and ctx.data.groups == {"default": {"total_cents": total}}
        )

    return bytes(work.release(report, decide=matches_request))


def exchange(sender: tn.Session, analyst: tn.Session, policy: tn.Governance) -> None:
    work = analyst.workflow(receive="analysis", release="report")
    request = sender.create({"values_cents": [2400, 1500]}, policy)
    reply = handle(work, request.forward())

    def accept(ctx: tn.AdmissionContext) -> bool:
        return (
            ctx.writer == analyst.did and ctx.use_context == READ and ctx.object_type == TOTAL
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
            and len(ctx.sources) == 1 and ctx.sources[0].references(request.snapshot)
        )

    result = sender.receive(reply, use=READ, decide=accept)
    assert result.inspect().groups == {"default": {"total_cents": 3900}}
    assert result.hidden_groups == []
    print(result.get("total_cents"), "cents")


if __name__ == "__main__":
    with peers() as (first, second, policy):
        exchange(first, second, policy)
        exchange(second, first, policy)
