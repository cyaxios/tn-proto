# TN-Proto

TN-Proto lets applications send data with a **policy** that specifies how to use it. A policy can define a calculation, the fields in its result and who may receive it.

The TN library signs and encrypts the message containing the data and its policy. Before opening the data, the receiving application verifies the signature and checks the policy against the intended use.

## Policies on a sum

In the [addition example](examples/add.py), application A sends `2` and `3` to application B in separate messages. One policy limits the reply to an integer total. The other requires the reply to identify both input messages as its sources.

Application B pairs an input check with a reply check in a TN workflow called `work`. The input check matches each message to its expected sender and policy. The reply check requires one integer field, `total`, and both source identifiers.

TN carries both identifiers and policies through the addition and runs the reply check before signing and encrypting the result.

```python
def add(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total": total}))
```

[Run the example](examples/keys.md) to verify the total, signature, sources and policies in both directions.

```text
A -> B -> A total 5 sources 2 policies 2
B -> A -> B total 5 sources 2 policies 2
```

## Policies on tables

| Operation | Rule in the example | Result |
| --- | --- | --- |
| [Filter rows with Polars](examples/polars.md) | The field that selects rows is confidential. | The internal sum is `2`. The same sum cannot be made public. |
| [Group rows with DuckDB](examples/duckdb.md) | Publish a sum only for groups with enough rows. | Raising the minimum from two rows to three excludes the only qualifying group. The SQL stays the same. |
| [Store a message in PostgreSQL](examples/postgres.md) | Storing a message requires separate permission. The table uses the message ID as its primary key. | Calculation permission alone leaves the table empty. The authorized insert creates one row. Retrying it with the same ID skips the duplicate. |

Each example [selects a policy locally](examples/keys.md#policy-selection) and repeats the operation through Unity Catalog. The catalog records which policy is active for each table.

## Protocol and tools

- [Message format and verification](docs/protocol.md#wire-format)
- [Signing keys and field access](docs/keys.md)
- [Rust library](https://github.com/cyaxios/tn-proto/tree/v2026.12.31/tn-proto/rust-sdk)
- [Model requests with TN-Llama](tn-llama/README.md)
- [Installation](docs/install.md) · [Downloads](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31) · [Build instructions](docs/release.md) · [License](tn-proto/LICENSE)
