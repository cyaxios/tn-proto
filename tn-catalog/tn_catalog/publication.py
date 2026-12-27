"""Stage immutable signed metadata for registration as a Unity external volume."""

import json
from pathlib import Path

from .unity import check, digest


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as stream:
            stream.write(data)
    except FileExistsError:
        check(path.read_bytes() == data, "existing edition differs from publication")


ARTIFACTS = ("compiled_policy.json", "profile.json", "policy.wasm", "data.json")


def stage_edition(root, selection, revision, *, artifacts=None):
    """Write the TN edition bundle. The data publisher keeps the sealed source separately."""
    record = selection.record
    check(len(record.contracts) == 1 and record.contracts[0].revision_id == revision.id
          and record.contracts[0].scope == revision.scope, "unexpected edition policy")
    check(bool(record.evaluator_artifacts) == bool(artifacts), "expected the signed evaluator set")
    directory = Path(root) / digest(record.id)
    key = digest(revision.id)
    _write(directory / "edition.tn", bytes(record.object))
    _write(directory / "revisions" / (key + ".tn"), bytes(revision.object))
    if artifacts:
        check(set(artifacts) == set(ARTIFACTS), "incomplete evaluator files")
        for filename in ARTIFACTS:
            _write(directory / "evaluators" / key / filename, artifacts[filename])
    manifest = {"schema": "tn.dataset.bundle.v1", "dataset": record.dataset, "edition": record.edition,
                "record_id": record.id, "revisions": [revision.id],
                "evaluators": [revision.id] if artifacts else []}
    _write(directory / "bundle.json", json.dumps(manifest, sort_keys=True).encode())
    return directory
