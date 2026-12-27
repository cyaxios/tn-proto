"""Build a local signed catalog for the Polars guide and open verified replies."""

from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import polars as pl
from tn import governed as g
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, Providers
from tn_polars import (
    CompiledPolicy, EvaluatorArtifactPaths, GovernedPolars,
    build_opa_wasm, verified_edition_entry,
)


COMPUTE = g.UseContext("analytics", "polars_guide", "calculate")
REPORT = g.UseContext("analytics", "polars_guide", "report")
REVIEW = g.UseContext("internal", "polars_guide", "review")
METADATA = g.UseContext("analytics", "polars_guide", "inspect_metadata")
OPERATIONS = ["load", "with_columns", "select", "filter", "group_by", "aggregate", "join", "release"]
INSTRUCTIONS = {
    "people": "Measure weight in kg and height in metres. Round mean weight to two decimal places.",
    "family": "Match family details to each person by name.",
    "balances": "Report the sum in cents. Match each balance to its eligibility by account.",
    "eligibility": "Include a balance only when the corresponding flag is true.",
}
FIELDS = {
    "people": {"name": "confidential", "birthdate": "confidential", "weight": "public", "height": "public"},
    "family": {"name": "confidential", "parent": "internal", "siblings": "internal"},
    "balances": {"account": "internal", "balance": "internal"},
    "eligibility": {"account": "internal", "eligible": "confidential"},
}


def policy_text(name):
    return f"""## guide.rows
### instruction
{INSTRUCTIONS[name]}
### use_for
Internal review of the Polars examples.
### do_not_use_for
Public reporting based on internal or confidential fields, including selection criteria.
### consequences
Retain the signed edition and input columns. Public aggregates require at least two source rows.
### on_violation_or_error
Withhold the report and check the selected edition.
"""


def evaluator(name, policy, rows, directory):
    compiled = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1", "policy_ref": policy.policy_ref,
        "fields": FIELDS[name],
        "release": {"public": {"allow_aggregates": True, "min_group_size": 2}},
    })
    directory = directory / name
    wasm, data = build_opa_wasm(compiled, directory, operations=OPERATIONS)
    schema = {key: str(dtype) for key, dtype in pl.DataFrame(rows).schema.items()}
    spec, profile = directory / "rules.json", directory / "profile.json"
    spec.write_text(json.dumps(compiled.to_dict()), encoding="utf-8")
    profile.write_text(json.dumps({"dtypes": schema}), encoding="utf-8")
    hashes = [sha256(path.read_bytes()).hexdigest() for path in (spec, profile, wasm, data)]
    binding = g.EvaluatorArtifactSet(policy.revision_id, *hashes)
    return binding, EvaluatorArtifactPaths(spec, profile, wasm, data)


class Guide:
    def __init__(self, publisher, analyst, directory):
        self.publisher, self.analyst = publisher, analyst
        self.directory = directory
        self.dag, self.catalog = g.PolicyDag(), g.DatasetCatalog()
        self.tables = {}
        self.sources = {}
        self.selections = {}

    def metadata(self, draft, admin, group):
        message = self.publisher.seal(draft.into_draft(admin))
        admitted = self.analyst.governance(message).accept(
            use=METADATA, groups=[group], decide=lambda ctx: ctx.writer == self.publisher.did,
        )
        return self.analyst.open(admitted, [group])

    def contract(self, name, admin):
        draft = g.PolicyRevisionDraft.from_markdown(
            self.publisher.did, policy_text(name), f"{name}.md", "guide.rows", name,
        )
        revision = g.PolicyRevision.from_opened(self.metadata(draft, admin, "policy_revision"))
        self.dag.admit(revision, lambda record, _: record.writer == self.publisher.did)
        return self.dag.select(revision.id, name, lambda record: record.scope == name)

    def load(self, name, table):
        admin = g.Governance.from_markdown(
            self.publisher.did, policy_text(name), "catalog.md", "guide.rows",
        )
        policy = self.contract(name, admin)
        rows = json.loads(table.write_json())
        source = self.publisher.seal(g.GovernedDraft("guide.rows", policy).group("input", {"rows": rows}))
        binding, paths = evaluator(name, policy, rows, self.directory)
        draft = g.DatasetEditionDraft(
            name, "v1", source, ["input"], [g.ContractBinding(policy.revision_id, name)],
            [COMPUTE, REPORT, REVIEW], "grant:polars-guide", [binding],
        )
        record = g.DatasetEdition.from_opened(self.metadata(draft, admin, "dataset_edition"))
        self.catalog.admit(record, self.dag, lambda item: item.writer == self.publisher.did)
        selection = self.catalog.select(name, "v1", record.id, COMPUTE)
        entry = verified_edition_entry(
            name, policy.fields, policy.revision_id, selection.record.evaluator_artifacts[0], paths,
        )
        frame = GovernedPolars.load_from_tn(
            bytes(source), session=self.analyst, use=COMPUTE, selection=selection,
            group="input", policies={policy.revision_id: entry},
            decide=lambda ctx: ctx.writer == self.publisher.did and ctx.use_context == COMPUTE
            and ctx.object.id == selection.source_object_id and len(ctx.policies) == 1
            and ctx.policies[0].matches_contract(policy),
        )
        if name == "people":
            frame = frame.with_columns(pl.col("birthdate").cast(pl.Date))
        self.tables[name] = frame
        self.sources[source.id] = name
        self.selections[name] = selection

    def publish(self, frame, to="internal"):
        if "birthdate" in frame.sources:
            frame = frame.with_columns(pl.col("birthdate").cast(pl.String))
        return frame.release_tn(
            use=REPORT, to=to, group="result", object_type="guide.report",
            decide=lambda ctx: ctx.writer == self.analyst.did and ctx.use_context == REPORT
            and ctx.destination == to and ctx.object_type == "guide.report"
            and set(ctx.data.groups) == {"result"},
        )

    def read(self, report):
        return self.publisher.receive(
            bytes(report), use=REVIEW, groups=["result"],
            decide=lambda ctx: ctx.writer == self.analyst.did and ctx.object_type == "guide.report"
            and self.catalog.accepts(ctx, self.dag),
        )


@contextmanager
def signed_tables(tables):
    """Use separate local signing identities for the data publisher and the analyst."""
    first, second = LocalIdentity("analytics"), LocalIdentity("analytics")
    inputs = ["input", "policy_revision", "dataset_edition"]
    keys = LocalKeys([*inputs, "result"])
    directory = PolicyDirectory()
    for identity, read, write in [(first, ["result"], inputs), (second, inputs, ["result"])]:
        actor = identity.resolve("analytics")
        directory.trust(actor)
        keys.assign(actor, read=read, publish=[*write, "tn.agents"])

    def connect(identity):
        return Providers(identity, keys, directory).session("analytics", workflows=[])

    with TemporaryDirectory() as path, connect(first) as publisher, connect(second) as analyst:
        guide = Guide(publisher, analyst, Path(path))
        for name, table in tables.items():
            guide.load(name, table)
        yield guide
