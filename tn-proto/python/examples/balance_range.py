"""Report the range of open balances without publishing an account or its balance."""

import re

import tn
from _portfolio import peers


def balance_range(accounts):
    cents = [row.balance for row in accounts if row.status.strip().casefold() == "open"]
    if len(cents) < 2:
        raise ValueError("A range requires at least two open accounts")
    dollars, remainder = divmod(max(cents) - min(cents), 100)
    return {"range": f"${dollars}.{remainder:02d}"}


ACCOUNT = "account.balance"
REPORT = "account.range"
RULES = """## account.balance
### instruction
Include {account} in the range only when its status is open.
### use_for
Internal review of the difference between the highest and lowest open balances.
### do_not_use_for
Disclosure of any individual account or its balance.
### consequences
Compare the range with the ledger.
### on_violation_or_error
Withhold the range if fewer than two accounts are open.
"""


def issue(sender, account, balance, status):
    contract = tn.Governance.from_markdown(
        sender.did, RULES.format(account=account), f"{account}.md", ACCOUNT,
    )
    return sender.create({"balance": balance, "status": status}, contract)


def exchange(analyst, reviewer):
    records = [
        issue(reviewer, "savings", 2400, "Open"),
        issue(reviewer, "checking", 1500, " open "),
        issue(reviewer, "reserve", 5000, "Closed"),
    ]
    expected = {row.snapshot.id: row.governance for row in records}

    def accept(ctx):
        policy = expected.get(ctx.object.id)
        return (
            policy is not None and ctx.writer == reviewer.did
            and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy)
        )

    def authorize(ctx):
        values = ctx.data.groups.get("default", {})
        return (
            {source.object_id for source in ctx.sources} == set(expected)
            and set(ctx.data.groups) == {"default"} and set(values) == {"range"}
            and re.fullmatch(r"\$[0-9]+\.[0-9]{2}", values["range"]) is not None
        )

    analyst.configure_receive(
        use=tn.UseContext("accounts", "balances", "calculate_range"), groups=["default"],
        object_type=ACCOUNT, decide=accept,
    )
    analyst.configure_release(
        use=tn.UseContext("accounts", "summary", "review_range"),
        to=reviewer.did, object_type=REPORT, decide=authorize,
    )
    work = analyst.workflow(receive="balances", release="summary")
    accounts = [work.receive(row.forward()) for row in records]
    reply = work.release(balance_range, accounts)
    result = reviewer.receive(
        reply.forward(), use=tn.UseContext("accounts", "review", "reconcile"),
        decide=lambda ctx: ctx.writer == analyst.did and ctx.object_type == REPORT
        and {s.object_id for s in ctx.sources} == set(expected)
        and {p.policy_ref for p in ctx.policies} == {p.policy_ref for p in expected.values()},
    )
    if result.get() != {"range": "$9.00"}:
        raise ValueError("The reported range differs from the ledger")
    print(result.get("range"), "verified against", len(result.policies), "account policies")


if __name__ == "__main__":
    with peers() as (first, second, _):
        exchange(first, second)
        exchange(second, first)
