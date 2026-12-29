"""Compare locally verified frames with frames loaded through Unity Catalog."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import polars as pl
from tn import governed as g
from tn_catalog import UnityCatalog
from tn_catalog.polars import load_frames
from tn_catalog.testing import example_server
from tn_polars import (
    CompiledPolicy, EvaluatorArtifactPaths, GovernedPolars, PolicyDenied,
    build_opa_wasm, verified_edition_entry,
)

from editions import Editions, sessions

COMPUTE = g.UseContext("analytics", "samples", "calculate")
REPORT = g.UseContext("analytics", "samples", "report")
REVIEW = g.UseContext("internal", "samples", "review")
TABLES = {
    "samples": [{"id": "A", "value": 2}, {"id": "B", "value": 3}],
    "flags": [{"id": "B", "include": False}, {"id": "A", "include": True}],
}
FIELDS = {
    "samples": {"id": "public", "value": "public"},
    "flags": {"id": "public", "include": "confidential"},
}
RULES = """## sample.rows
### instruction
Join samples to flags by ID. Sum the values whose flag is true.
### use_for
Internal totals.
### do_not_use_for
Public reporting of confidential selection criteria or totals based on them.
### consequences
Keep both table references and the columns used to filter the report.
### on_violation_or_error
Withhold the report.
"""


def selected_total(samples, flags):
    return (
        samples.join(flags, on="id", how="left")
        .filter(pl.col("include"))
        .select(pl.col("value").sum().alias("total"))
    )


def issue(editions, name, rows, directory):
    policy = editions.policy(name, RULES, "sample.rows")
    rules = CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1", "policy_ref": policy.policy_ref,
        "fields": FIELDS[name],
        "release": {"public": {"allow_aggregates": True, "min_group_size": 1}},
    })
    ops = ["load", "join", "filter", "select", "aggregate", "release"]
    wasm, data = build_opa_wasm(rules, directory, operations=ops)
    schema = {k: str(dtype) for k, dtype in pl.DataFrame(rows).schema.items()}
    artifacts = {
        "compiled_policy.json": json.dumps(rules.to_dict()).encode(),
        "profile.json": json.dumps({"dtypes": schema}).encode(),
        "policy.wasm": wasm.read_bytes(), "data.json": data.read_bytes(),
    }
    for name_on_disk in ("compiled_policy.json", "profile.json"):
        (directory / name_on_disk).write_bytes(artifacts[name_on_disk])
    hashes = [sha256(content).hexdigest() for content in artifacts.values()]
    signed = g.EvaluatorArtifactSet(policy.revision_id, *hashes)
    table = editions.issue(name, "v1", policy, "sample.rows", rows, [COMPUTE, REPORT, REVIEW], [signed])
    return table, artifacts


def local_frame(editions, reader, table, directory, accept):
    wire, selection = table
    name = selection.dataset
    binding, = selection.record.contracts
    policy = editions.revisions.select(binding.revision_id, name, editions.trusted)
    files = EvaluatorArtifactPaths(
        directory / "compiled_policy.json", directory / "profile.json",
        directory / "policy.wasm", directory / "data.json",
    )
    signed, = selection.record.evaluator_artifacts
    entry = verified_edition_entry(name, policy.fields, policy.revision_id, signed, files)
    return GovernedPolars.load_from_tn(
        wire, session=reader, use=COMPUTE, selection=selection, group="input",
        policies={policy.revision_id: entry}, decide=accept,
    )


def unity_frames(server, publisher, reader, names, use, accept):
    catalog = UnityCatalog(
        server.url, server.namespace, root=server.root,
        authority=publisher.did, source=server.sources.__getitem__,
    )
    return load_frames(reader, catalog, names, use=use, decide=accept)


def show(mode, frames, editions, reader, expected):
    total = selected_total(**frames)

    def publish(audience):
        return total.release_tn(
            use=REPORT, to=audience, group="result", object_type="sample.report",
            decide=lambda ctx: ctx.writer == reader.did and ctx.use_context == REPORT
            and ctx.destination == audience and ctx.object_type == "sample.report"
            and set(ctx.data.groups) == {"result"},
        )

    reply = editions.read(publish("internal"), reader, expected,
                          use=REVIEW, kind="sample.report", audience="internal")
    rows = reply.get("rows", group="result")
    if rows != [{"total": 2}] or len(reply.policies) != 2:
        raise ValueError("Unexpected total or policy count")
    print(mode, rows, sorted(b.dataset for b in reply.dataset_bindings))
    try:
        publish("public")
    except PolicyDenied as error:
        if "non-public row-selection source" not in str(error):
            raise
        print(mode, "public result withheld because the filter uses a confidential field")
    else:
        raise RuntimeError("Confidential selection was published")


def run(publisher, reader, root):
    editions = Editions(publisher)
    issued = {k: issue(editions, k, rows, root / k) for k, rows in TABLES.items()}
    expected = [table[1] for table, _ in issued.values()]

    def accept(ctx):
        return ctx.writer == publisher.did and ctx.object_type == "sample.rows" and ctx.use_context == COMPUTE

    local = {k: local_frame(editions, reader, table, root / k, accept) for k, (table, _) in issued.items()}
    show("Local", local, editions, reader, expected)
    with example_server() as server:
        for table, artifacts in issued.values():
            editions.publish(server, table, artifacts)
        frames = unity_frames(server, publisher, reader, TABLES, COMPUTE, accept)
        show("Unity", frames, editions, reader, expected)


if __name__ == "__main__":
    with sessions("analytics") as pair, TemporaryDirectory() as folder:
        run(*pair, Path(folder))
