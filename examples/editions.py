"""Temporary signing identities and signed dataset editions for the examples."""

from contextlib import contextmanager

from tn import governed as g
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, Providers


@contextmanager
def sessions(app):
    metadata = ["policy_revision", "dataset_edition"]
    inputs = ["input", *metadata]
    keys = LocalKeys([*inputs, "result"])
    trust = PolicyDirectory()

    def connect(read, publish):
        identity = LocalIdentity(app)
        actor = identity.resolve(app)
        trust.trust(actor)
        keys.assign(actor, read=read, publish=[*publish, "tn.agents"])
        return Providers(identity, keys, trust).session(app, workflows=[])

    with connect(["result", *metadata], inputs) as publisher, connect(inputs, ["result"]) as reader:
        yield publisher, reader


class Editions:
    """Create signed revisions and select the permitted use of each table."""

    def __init__(self, publisher):
        self.publisher = publisher
        self.revisions = g.PolicyDag()
        self.catalog = g.DatasetCatalog()

    def trusted(self, item):
        return item.writer == self.publisher.did

    def metadata(self, draft, policy, group):
        obj = self.publisher.seal(draft.into_draft(policy))
        inspect = g.UseContext("publisher", "catalog", "inspect_metadata")
        grant = self.publisher.governance(obj).accept(
            use=inspect, groups=[group],
            decide=lambda ctx: self.trusted(ctx) and ctx.use_context == inspect,
        )
        return self.publisher.open(grant, [group])

    def policy(self, name, text, kind):
        writer = self.publisher.did
        admin = g.Governance.from_markdown(writer, text, "catalog.md", kind)
        draft = g.PolicyRevisionDraft.from_markdown(writer, text, name + ".md", kind, name)
        revision = g.PolicyRevision.from_opened(self.metadata(draft, admin, "policy_revision"))
        self.revisions.admit(revision, lambda record, _: self.trusted(record))
        return self.revisions.select(revision.id, name, self.trusted)

    def issue(self, name, version, policy, kind, rows, uses, evaluators=()):
        draft = g.GovernedDraft(kind, policy).group("input", {"rows": rows})
        source = self.publisher.seal(draft)
        binding = g.ContractBinding(policy.revision_id, name)
        edition = g.DatasetEditionDraft(
            name, version, source, ["input"], [binding], uses, "grant:" + name, list(evaluators),
        )
        opened = self.metadata(edition, policy, "dataset_edition")
        record = g.DatasetEdition.from_opened(opened)
        self.catalog.admit(record, self.revisions, self.trusted)
        return bytes(source), self.catalog.select(name, version, record.id, uses[0])

    def publish(self, server, table, artifacts=None):
        wire, selection = table
        binding, = selection.record.contracts
        revision = self.revisions.get(binding.revision_id)
        server.publish(selection, revision, wire, artifacts=artifacts)

    def read(self, report, reader, expected, *, use, kind, audience):
        def accept(ctx):
            return (
                ctx.writer == reader.did and ctx.object_type == kind and ctx.use_context == use
                and ctx.governance.allowed_destinations() == {audience}
                and {s.object_id for s in ctx.sources} == {s.source_object_id for s in expected}
                and self.catalog.accepts(ctx, self.revisions)
            )

        opened = self.publisher.receive(bytes(report), use=use, groups=["result"], decide=accept)
        if len(opened.dataset_bindings) != len(expected) or any(
            s.binding not in opened.dataset_bindings for s in expected
        ):
            raise ValueError("Unexpected report inputs")
        return opened
