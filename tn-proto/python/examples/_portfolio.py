"""Local identities and policy for the portfolio examples. Keys last for this run."""

from collections.abc import Iterator
from contextlib import contextmanager

import tn
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, PolicyRequest, Providers

POSITIONS = "portfolio.positions"
TOTAL = "portfolio.total"
CALCULATE = tn.UseContext("portfolio", "analysis", "sum")
PUBLISH = tn.UseContext("portfolio", "report", "publish")
READ = tn.UseContext("portfolio", "review", "read_total")

RULES = """## portfolio.positions
### instruction
Sum position values in cents.
### use_for
Portfolio analysis and review of totals.
### do_not_use_for
Distribution of individual positions to report readers.
### consequences
Review the report before distribution.
### on_violation_or_error
Withhold the report.
"""


def only_total(ctx: tn.ReleaseContext) -> bool:
    """The route sets the output type. Check the actual working data before signing."""
    data = ctx.data
    groups = data.groups
    return (
        data.object_type == TOTAL and data.snapshot is None and not data.hidden_groups
        and set(groups) == {"default"} and set(groups["default"]) == {"total_cents"}
        and type(groups["default"]["total_cents"]) is int
        and len(ctx.sources) == 1 and ctx.sources[0].object_type == POSITIONS
    )


@contextmanager
def peers() -> Iterator[tuple[tn.Session, tn.Session, tn.Governance]]:
    """Give each peer its own signing identity and access to the same group."""
    identities = LocalIdentity("portfolio"), LocalIdentity("portfolio")
    keys = LocalKeys(["default"])
    directory = PolicyDirectory()
    for identity in identities:
        actor = identity.resolve("portfolio")
        directory.trust(actor)
        keys.assign(actor, read=["default"], publish=["default", "tn.agents"])

    authority = identities[0].resolve("portfolio")
    policy = tn.Governance.from_markdown(authority.did, RULES, "agents.md", POSITIONS)
    for use in (CALCULATE, PUBLISH):
        directory.add_policy(PolicyRequest(POSITIONS, use), policy)

    def connect(identity: LocalIdentity) -> tn.Session:
        session = Providers(identity, keys, directory).session("portfolio", workflows=[])
        session.configure_receive(
            use=CALCULATE, groups=["default"], object_type=POSITIONS, decide=directory.accept,
        )
        session.configure_release(
            use=PUBLISH, to="reporting", object_type=TOTAL,
            decide=lambda ctx: directory.release(ctx) and only_total(ctx),
        )
        return session

    with connect(identities[0]) as first, connect(identities[1]) as second:
        yield first, second, policy


def total_cents(data: tn.DataObject) -> int:
    """Check the application's field types after TN admits the message."""
    values = data.get("values_cents")
    if not isinstance(values, list) or not values:
        raise ValueError("expected a nonempty list of position values")
    total = 0
    for amount in values:
        if type(amount) is not int:
            raise ValueError("each position must be an integer number of cents")
        total += amount
    return total
