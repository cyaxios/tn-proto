"""A local statement writer and reviewer with independently configured routes."""

from contextlib import contextmanager
from pathlib import Path

import tn


def combined(ctx, expected):
    return (
        len(ctx.sources) == len(expected)
        and {s.object_id for s in ctx.sources} == set(expected)
        and len(ctx.policies) == len(expected)
        and {p.policy_ref for p in ctx.policies} == {p.policy_ref for p in expected.values()}
    )


def incoming(selection, writer):
    def accept(ctx):
        policy = selection.get(ctx.object.id)
        return (
            ctx.writer == writer and policy is not None and len(ctx.policies) == 1
            and ctx.policies[0].matches_contract(policy)
        )
    return accept


def workflow(session, expected, line):
    session.configure_receive(
        use=tn.UseContext("portfolio", "statement", "calculate"),
        groups=["default"], object_type="statement.input",
        decide=incoming(expected, session.did),
    )
    session.configure_release(
        use=tn.UseContext("portfolio", "review", "reconcile"),
        to=session.did, object_type="statement.report",
        decide=lambda ctx: ctx.destination == session.did and combined(ctx, expected)
        and ctx.data.groups == {"default": {"line": line}},
    )
    return session.workflow(receive="statement", release="review")


@contextmanager
def accounts():
    text = Path(__file__).with_name("statement.policy").read_text(encoding="utf8")
    with tn.Session(text, groups=["default"], policy_id="statement.policy") as session:
        ledger = "BALANCE $39.00"
        fields = {"label": "Balance", "fund": 2400, "pension": 1500}
        records = [
            session.create({"value": value}, session.policy("statement." + name),
                           object_type="statement.input")
            for name, value in fields.items()
        ]
        expected = {row.snapshot.id: row.governance for row in records}
        work = workflow(session, expected, ledger)

        def review(reply):
            result = session.receive(
                reply.forward(), use=tn.UseContext("portfolio", "statement", "display"),
                groups=["default"], decide=lambda ctx: ctx.writer == session.did
                and ctx.object_type == "statement.report" and combined(ctx, expected),
            )
            if result.get() != {"line": ledger}:
                raise ValueError("Statement differs from the ledger")
            return result.get("line")

        yield work, [work.receive(r.forward()) for r in records], review
