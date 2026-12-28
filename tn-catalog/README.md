# Signed table policies in Unity Catalog

The analyst asks DuckDB for a subtotal or loads a Polars frame. The driver looks up the active edition for each table. Unity supplies the location of its signed policy. The application supplies the trusted publisher, a mounted directory and a function that reads a sealed data object by ID.

## Connection settings

```python
import os
from tn_catalog import UnityCatalog

catalog = UnityCatalog(
    os.environ["UC_URL"],
    os.environ["UC_NAMESPACE"],             # catalog.schema
    root=os.environ["TN_EDITION_ROOT"],
    authority=os.environ["TN_AUTHORITY_DID"],
    source=read_sealed_object,              # object ID -> bytes
    token=os.environ.get("UC_TOKEN"),
)
```

The authority comes from trusted deployment settings. Use HTTPS for remote Unity servers. The signed files must be readable on the client under the configured root. Unity holds the index and volume locations. Business rows remain in the source store.

The adapter checks the signed edition and policy revision against their expected IDs before opening either metadata group. The embedded rules match the requested use against the edition and require verification of the named source. Only then does the adapter call `read_sealed_object`. It verifies the returned object's signature and binding before passing it to the table adapter.

## DuckDB queries

```python
from tn_duckdb import connect

con = connect(session, catalog=catalog, purpose="quickstart", audience="public",
              accept=admit, release=publish)
rows = revenue(con).fetchall()
```

[The revenue function](../tn-duckdb/examples/duckdb_queries.py) uses ordinary SQL. Each call resolves the tables named by the query. The driver checks the current assignments again before signing the report. A changed or unavailable assignment stops the operation. An offline caller can explicitly pass signed inputs and their selections in place of the catalog.

## Polars frames

```python
from tn import governed as g
from tn_catalog.polars import load_frames
from queries import average_weight, born_before_1990

frames = load_frames(session, catalog, ["people"], decide=admit,
                     use=g.UseContext("analytics", "polars_guide", "calculate"))
report = average_weight(born_before_1990(frames["people"]))
```

[The Polars guide](../tn-proto/python/examples/polars_guide/README.md) loads all inputs against one policy index. TN verifies each edition and the hashes of its OPA evaluator files. A loaded frame retains that edition. Loading a new frame resolves the active policy again.

## Publisher records

The publisher signs a TN policy revision, seals the data under that revision and signs a dataset edition binding both. This adapter supports one independent policy revision per table with the table name as its scope. A policy update requires a new bound source and edition, even when the rows stay the same.

1. Store sealed data by its signed source ID. Use `stage_edition` to write the edition and revision under `<root>/<edition record digest>/`. For Polars, include the signed evaluator files.
2. Register that directory as the external Unity volume `<catalog>.<schema>.tn_edition_<digest>`. Use an absolute `file://` location.
3. Set `<schema>.dataset.<table>` in the properties of `<catalog>.tn_policies` to `<digest>:<volume UUID>`. Use the lowercase hexadecimal digest without its prefix. Preserve other assignments and recompute `tn_manifest_sha256` with `tn_catalog.unity.properties`. Publish related changes together.

Unity controls which signed edition is active. The TN verification keys establish who signed it. A publisher updating a shared index must coordinate with other publishers.

## Example server

The examples start an isolated HTTP fixture by default. Set `TN_EXAMPLE_UNITY_URL` to a disposable local Unity server such as `http://127.0.0.1:8080` to exercise the Java service. Each run creates a fresh catalog for temporary example data. Discard the test server afterwards. Applications with an existing catalog use the read-only connection above.
