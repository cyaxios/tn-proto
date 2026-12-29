"""Add two signed values. Verify the reply against both original messages."""

import argparse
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


def exchange(sender, receiver):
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
    return reply, result


def display(route, result):
    row = result.snapshot.envelope
    print(route)
    print("device_identity", row["device_identity"])
    print("default fields", sorted(row["default"]["field_hashes"]))
    for group in ("default", "tn.agents"):
        print(f"{group}.ciphertext {row[group]['ciphertext'][-48:]}")
    print("Verified total", result.get("total"))
    print("Verified sources", len(result.governance.sources))
    for rule in sorted(policy.get("consequences") for policy in result.policies):
        print(rule)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wire", action="store_true", help="Print only the signed replies as JSON lines.")
    args = parser.parse_args()
    with applications() as (a, b):
        for sender, receiver, route in [(a, b, "A -> B -> A"), (b, a, "B -> A -> B")]:
            reply, result = exchange(sender, receiver)
            if args.wire:
                print(reply.decode("utf-8"))
            else:
                display(route, result)
