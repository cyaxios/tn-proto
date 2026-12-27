"""Load governed Polars frames using the current signed Unity assignments."""

from tn_polars import EvaluatorArtifactPaths, GovernedPolars, verified_edition_entry

from .publication import ARTIFACTS
from .unity import check, digest


def _load(table, session, use, decide):
    selection, policy = table.selection, table.policy
    artifacts = selection.record.evaluator_artifacts
    check(len(artifacts) == 1, "expected one signed Polars evaluator")
    root = table.path / "evaluators" / digest(policy.revision_id)
    paths = [root / filename for filename in ARTIFACTS]
    check(all(p.resolve(strict=True) == p and p.is_file() for p in paths), "invalid evaluator path")
    entry = verified_edition_entry(selection.dataset, policy.fields, policy.revision_id,
                                   artifacts[0], EvaluatorArtifactPaths(*paths))

    def accept(ctx):
        return (ctx.use_context == use and ctx.object.id == selection.source_object_id
                and len(ctx.policies) == 1 and ctx.policies[0].matches_contract(policy) and decide(ctx))

    return GovernedPolars.load_from_tn(
        table.wire, session=session, use=use, selection=selection, group="input",
        policies={policy.revision_id: entry}, decide=accept,
    )


def load_frames(session, catalog, datasets, *, use, decide):
    """Resolve all tables together. Each returned frame retains the signed edition it opened."""
    snapshot = catalog.resolve(session, datasets, use)
    frames = {name: _load(table, session, use, decide) for name, table in snapshot.tables.items()}
    snapshot.confirm()
    return frames
