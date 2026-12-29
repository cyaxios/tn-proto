# Polars filters and confidential fields

A filter can use information that the result never displays. In this example, `samples` contains public values. A second table, `flags`, says which values to include. The policy marks only the `include` field as confidential. Joining the tables on `id` pairs each value with its flag.

| ID | Value | Include |
| --- | ---: | --- |
| A | 2 | True |
| B | 3 | False |

The filter keeps A, so the sum is `2`. Publishing that sum would reveal which value the filter selected.

```python
import polars as pl

def selected_total(samples, flags):
    return (
        samples.join(flags, on="id", how="left")
        .filter(pl.col("include"))
        .select(pl.col("value").sum().alias("total"))
    )
```

## Internal and public results

Run the [filter example](polars_filter.py) after [installing the adapters](../docs/install.md#adapter-installation). The internal result identifies both tables. TN tracks the field used to select rows. The Polars adapter refuses to publish the sum because the policy restricts results based on that field.

```sh
python examples/polars_filter.py
```

```text
Local [{'total': 2}] ['flags', 'samples']
Local public result withheld because the filter uses a confidential field
Unity [{'total': 2}] ['flags', 'samples']
Unity public result withheld because the filter uses a confidential field
```

## Keys and local policy

The example passes [two signing identities](keys.md) to `run`. One supplies the tables. The other reads them and signs the result. The application that supplied the tables verifies the returned sum, both policies and both table identifiers.

```python
with sessions("analytics") as pair, TemporaryDirectory() as folder:
    run(*pair, Path(folder))
```

The adapter evaluates the rules with a compiled Open Policy Agent module, `policy.wasm`. A signed edition links a table to its policy revision. It lists hashes for the module, field rules, schema and policy data. The local loader checks the files against these hashes. The application supplies `accept` to check the sender, data type and requested calculation.

```python
from tn import governed as g
from tn_polars import EvaluatorArtifactPaths, GovernedPolars, verified_edition_entry

COMPUTE = g.UseContext("analytics", "samples", "calculate")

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
```

## Unity Catalog

With a [catalog connection](keys.md#policy-selection), the loader looks up both tables together. For each table, Unity identifies the active edition. The loader verifies its signature and policy files, then applies the same `accept` check.

```python
from tn_catalog import UnityCatalog
from tn_catalog.polars import load_frames

def unity_frames(server, publisher, reader, names, use, accept):
    catalog = UnityCatalog(
        server.url, server.namespace, root=server.root,
        authority=publisher.did, source=server.sources.__getitem__,
    )
    return load_frames(reader, catalog, names, use=use, decide=accept)
```
