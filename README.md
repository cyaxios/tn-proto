# TN-Proto

An application receives `{"total_cents": 3900}`. Before posting the total to a ledger, it needs to know who calculated it, which balances contributed and whether the result can be used for reconciliation.

**TN-Proto carries data and its conditions of use in a signed, encrypted message.** The signature identifies the writer. Source references identify the balances. The application checks the signed policy against its intended use. A group key opens just the fields assigned to that group.

The same application can send a signed answer. HTTP, files and queues can carry the message bytes.

The Rust library implements the protocol. The Python SDK exposes it through `tn.Session`. The examples below use Python and amounts in cents.

## Installation

```sh
python -m pip install "tn-proto==2026.12.31"
python -c "import tn; print(tn.__version__)"
```

Use a fresh CPython 3.12 environment. The protocol package comes from PyPI. The [adapter installer](docs/install.md#adapter-installation) uses the wheel checksums from the GitHub release. The [offline packages](docs/install.md#offline-installations) include the examples and TN-Llama CPU server.

## Reading a signed balance

The [standalone Python example](tn-proto/python/README.md#read-a-signed-balance) uses a temporary identity to publish and read a balance of 2,400 cents. Its policy permits reconciliation and requires the reader to compare the balance with the ledger before confirming it.

```python
balance = session.create({"cents": 2400}, expected, object_type="account.balance")
wire = balance.forward()
received = session.receive(
    wire, use=tn.UseContext("ledger", "reconciliation", "read"),
    groups=["default"], decide=accept,
)
ledger_cents = 2400
if received.get("cents") != ledger_cents:
    raise ValueError("Balance differs from the ledger")
```

`expected` is the contract the application trusts. `forward()` returns the unchanged signed publication as bytes. On receipt TN verifies the signature, then calls the application's `accept` function to check the writer, type and policy before opening the balance. Setting `ledger_cents` to `2401` fails the comparison even when the signature is valid.

For a [file handoff between processes](docs/keys.md#file-handoff-between-processes), the publisher writes the bytes to disk. A second process loads its keys and checks the message for its own purpose.

## A signed total between two applications

An analyst has a fund balance of 2,400 cents. A reviewer supplies a pension balance of 1,500 cents. The reviewer wants the combined balance and a way to verify its sources. The individual account records stay out of the reply.

Run the [portfolio example](tn-proto/python/examples/portfolio_arithmetic.py) from the source or extracted release directory.

```sh
python tn-proto/python/examples/portfolio_arithmetic.py
```

```text
3900 cents reconciled
3900 cents reconciled
```

The first line confirms that the reviewer verified the reply and matched it to the ledger. The second line comes from the same calculation with the peers' roles reversed.

### Application code

Each peer signs its own position. The analyst passes `fund.forward()` and `pension.forward()` to a workflow called `work`. A workflow pairs the checks for incoming positions with the checks for an outgoing report.

```python
def summarize(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total_cents": total}))
```

[Peer configuration](tn-proto/python/examples/_portfolio.py) sets up the keys. [The exchange](tn-proto/python/examples/portfolio_arithmetic.py) defines the checks.

| Step | What TN does | What the application checks |
| --- | --- | --- |
| Receive | Verifies the writer's signature and the policy binding before opening an admitted group. | The writer and contract match the expected position. |
| Add | Carries both policies and source references through `+` on two `tn.GovernedNumber` values. | The calculation uses the units specified by both contracts. |
| Release | Signs and encrypts a new publication for the configured destination. | The only output field is an integer total with exactly the expected sources. |
| Review | Verifies the reply and exposes its source and policy references. | The expected analyst signed it, both positions contributed and the total matches the ledger. |

### Policies on filtered data

Suppose only the first account is eligible. The result is now 2,400 cents. The second account still affects the answer because its eligibility flag determined which balance to exclude.

```python
def eligible_total(accounts):
    return sum(account.balance for account in accounts if account.eligible)


reply = work.release(eligible_total, accounts)
```

Passing the function to `release` lets TN observe the comparisons as Python executes them. The [eligibility example](tn-proto/python/examples/eligible_balances.py) checks both source references on the reply. Calling `get()` hands ordinary Python data to the application. A later sum of those plain values has no automatic link back to the signed records.

## Policies, keys and messages

A message can place account numbers and balances in different groups. A service with keys for balances and `tn.agents` can calculate a total without opening the account numbers.

TN carries the policy in the encrypted `tn.agents` group. The policy specifies the task, permitted and excluded uses, required actions and response to failure. The receiving application supplies the trusted writers and contracts, identifies the requested use and implements the required actions. For example, the SQLite adapter verifies the credited amount before committing a settlement. The [integration guide](INTEGRATIONS.md) shows how the shared Rust runtime evaluates compiled Open Policy Agent rules.

TN compresses governance with Zstandard before encryption. The default message is self-contained. With split governance and local caching enabled, the BTN publisher can reuse sealed rules. A reader with a verified match skips decryption and decompression of those rules. A miss reads the encrypted rules carried in the message. TN checks the current binding and requested use on every receipt.

- [Wire format and policy reuse](docs/protocol.md) shows a generated envelope summary, visible metadata and cache settings.
- [Keys and peer identities](docs/keys.md) covers separate signers, persistent keys and group permissions.
- [Governed text and numbers](tn-proto/python/examples/governed_types/README.md) follows a total through formatting and display.

## Integration guides

| Task | Guide |
| --- | --- |
| Look up a signed edition and its policy revisions | [Unity Catalog](tn-catalog/README.md) |
| Track columns through filters, joins and aggregates | [Polars](tn-proto/python/examples/polars_guide/README.md) |
| Apply minimum group sizes, rounding and attribution to SQL results | [DuckDB](tn-duckdb/README.md) |
| Store sealed messages and run approved reports locally | [PostgreSQL and Supabase](tn-postgres/README.md) |
| Reconcile a credit and return the same receipt after a retry | [SQLite](tn-proto/python/examples/README.md#sqlite-settlement-with-open-policy-agent) |
| Use signed inputs with Chat Completions and Responses | [TN-Llama](tn-llama/README.md) |

## Implementation and releases

The [Rust SDK](https://github.com/cyaxios/tn-proto/tree/main/tn-proto/rust-sdk) exposes the core session and publication APIs. The [build and release guide](docs/release.md) describes the tagged source, native builds, Python wheels and verification steps. See the [license](tn-proto/LICENSE).
