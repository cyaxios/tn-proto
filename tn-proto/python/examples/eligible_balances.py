"""Sum eligible balances in cents and reconcile the signed total at the reviewer."""

import tn
from _portfolio import peers


def eligible_total(accounts):
    return sum(account.balance for account in accounts if account.eligible)


ACCOUNT = "account.balance"
TOTAL = "account.eligible_total"
RULES = """## account.balance
### instruction
Include the balance in cents when the account is eligible.
### use_for
Balance reconciliation.
### do_not_use_for
Distribution of individual balances or eligibility flags.
### consequences
Reconcile the total with the ledger before distribution.
### on_violation_or_error
Withhold the report.
"""


def issue(sender: tn.Session, policy_id: str, balance: int, eligible: bool) -> tn.DataObject:
    policy = tn.Governance.from_markdown(sender.did, RULES, policy_id, ACCOUNT)
    return sender.create({"balance": balance, "eligible": eligible}, policy)


def exchange(analyst: tn.Session, reviewer: tn.Session, ledger_cents: int) -> None:
    included = issue(reviewer, "savings.md", 2400, True)
    excluded = issue(reviewer, "checking.md", 1500, False)
    records = [included, excluded]
    expected = {item.snapshot.id: item.governance for item in records}

    def accept(ctx: tn.AdmissionContext) -> bool:
        policy = expected.get(ctx.object.id)
        return (
            policy is not None and ctx.writer == reviewer.did
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
        )

    def check_total(ctx: tn.ReleaseContext) -> bool:
        groups = ctx.data.groups
        return (
            {s.object_id for s in ctx.sources} == set(expected)
            and set(groups) == {"default"} and set(groups["default"]) == {"value"}
            and type(groups["default"]["value"]) is int
        )

    analyst.configure_receive(
        use=tn.UseContext("accounts", "balances", "calculate"), groups=["default"],
        object_type=ACCOUNT, decide=accept,
    )
    analyst.configure_release(
        use=tn.UseContext("accounts", "summary", "reconcile"),
        to=reviewer.did, object_type=TOTAL, decide=check_total,
    )
    work = analyst.workflow(receive="balances", release="summary")
    accounts = [work.receive(item.forward()) for item in records]
    reply = work.release(eligible_total, accounts)
    result = reviewer.receive(
        reply.forward(), use=tn.UseContext("accounts", "review", "reconcile"),
        decide=lambda ctx: ctx.writer == analyst.did and ctx.object_type == TOTAL
        and {s.object_id for s in ctx.sources} == set(expected)
        and {p.policy_ref for p in ctx.policies} == {p.policy_ref for p in expected.values()},
    )
    if result.get() != {"value": ledger_cents}:
        raise ValueError("Eligible total differs from the ledger")
    print(result.get("value"), "cents reconciled")


if __name__ == "__main__":
    with peers() as (a, b, _):
        exchange(a, b, ledger_cents=2400)
        exchange(b, a, ledger_cents=2400)
