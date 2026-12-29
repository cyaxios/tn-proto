"""Add two signed values. Verify the reply against both original messages."""

from contextlib import contextmanager

import tn
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, Providers

READ = tn.UseContext("numbers", "addition", "read")
RETURN = tn.UseContext("numbers", "reply", "return_sum")
CHECK = tn.UseContext("numbers", "check", "verify_sum")
RULES = """## number
### instruction
Add this value to the other input.
### use_for
A sum for the application that sent the inputs.
### do_not_use_for
Sharing individual values.
### consequences
{requirement}
### on_violation_or_error
Withhold the result.
"""


@contextmanager
def applications():
    keys = LocalKeys(["default"])
    trust = PolicyDirectory()

    def connect():
        identity = LocalIdentity("numbers")
        actor = identity.resolve("numbers")
        trust.trust(actor)
        keys.assign(actor, read=["default"], publish=["default", "tn.agents"])
        return Providers(identity, keys, trust).session("numbers", workflows=[])

    with connect() as a, connect() as b:
        yield a, b


def message(sender, value, name, requirement):
    policy = tn.Governance.from_markdown(
        sender.did, RULES.format(requirement=requirement), name, "number",
    )
    return sender.create({"value": value}, policy), policy


def configure(receiver, sender, expected):
    def accept(ctx):
        policy = expected.get(ctx.object.id)
        return (
            ctx.writer == sender.did and policy is not None and len(ctx.policies) == 1
            and ctx.policies[0].matches_contract(policy)
        )

    def only_total(ctx):
        groups = ctx.data.groups
        return (
            {s.object_id for s in ctx.sources} == set(expected)
            and set(groups) == {"default"} and set(groups["default"]) == {"total"}
            and type(groups["default"]["total"]) is int
        )

    receiver.configure_receive(use=READ, groups=["default"], object_type="number", decide=accept)
    receiver.configure_release(use=RETURN, to=sender.did, object_type="sum", decide=only_total)
    return receiver.workflow(receive="addition", release="reply")


def add(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total": total}))


def exchange(sender, receiver, route):
    first, a = message(sender, 2, "left.md", "Return only the integer total.")
    second, b = message(sender, 3, "right.md", "Keep references to both inputs.")
    expected = {first.snapshot.id: a, second.snapshot.id: b}
    work = configure(receiver, sender, expected)
    reply = add(work, first.forward(), second.forward())

    def verify(ctx):
        return (
            ctx.writer == receiver.did and ctx.object_type == "sum"
            and {s.object_id for s in ctx.sources} == set(expected)
            and {p.policy_ref for p in ctx.policies} == {a.policy_ref, b.policy_ref}
        )

    result = sender.receive(reply, use=CHECK, groups=["default"], decide=verify)
    if result.get() != {"total": 5} or len(result.policies) != 2 or len(result.governance.sources) != 2:
        raise ValueError("Unexpected sum or missing input")
    print(route, "total", result.get("total"), "sources", len(result.governance.sources),
          "policies", len(result.policies))


if __name__ == "__main__":
    with applications() as (a, b):
        exchange(a, b, "A -> B -> A")
        exchange(b, a, "B -> A -> B")
