# TN-Proto

TN-Proto sends data and policies together in signed, encrypted messages. You [implement policy instructions in code and tests](INTEGRATIONS.md#translating-the-policy-into-behavior). When you combine values or filter records, TN tracks which inputs contribute to your result and includes their policies and source references in your reply.

[Installation](docs/install.md) · [Keys](examples/keys.md) · [Wire format](docs/protocol.md#wire-format) · [TN-Llama](#tn-llama) · [Downloads](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31)

## Governed calculations

A policy can tell one application how to calculate a total and another how to check it. In [eligible_balances.py](tn-proto/python/examples/eligible_balances.py), both accounts carry these instructions.

> Include the balance in cents when the account is eligible.
>
> Reconcile the total with the ledger before distribution.

Each signed message in `records` pairs a balance with an eligibility flag.

| Balance in cents | Eligible |
| ---: | :--- |
| 2400 | Yes |
| 1500 | No |

Before your filter runs, [`work.receive`](tn-proto/python/examples/eligible_balances.py) checks each message against your configured signer and policy.

```python
def eligible_total(accounts):
    return sum(account.balance for account in accounts if account.eligible)


accounts = [work.receive(item.forward()) for item in records]
reply = work.release(eligible_total, accounts)
```

Pass `eligible_total` to `work.release` so TN can track eligibility checks. Excluding the 1500-cent balance still requires reading that account’s flag, so `reply` carries [both policies and both source references](docs/protocol.md#signed-replies).

Back at the sender, `reviewer.receive` verifies the signature and checks both source IDs and policies before returning `result`. Your code then compares that total with `ledger_cents`.

```python
if result.get() != {"value": ledger_cents}:
    raise ValueError("Eligible total differs from the ledger")
print(result.get("value"), "cents reconciled")
```

Run the exchange in both directions. Each application prints its verified total.

```sh
python tn-proto/python/examples/eligible_balances.py
```

```text
2400 cents reconciled
2400 cents reconciled
```

## Encrypted reply

In [add.py](examples/add.py), application A sends `2` and `3` to B in separate messages. Adding governed values with `+` carries their policies and source references into `total`.

```python
def add(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total": total}))
```

B’s [signed reply](docs/wire/sum.json) has two encrypted groups.

| Group | Contents |
| --- | --- |
| `default` | Sum of both values |
| `tn.agents` | Instructions, permitted and excluded uses, consequences, error handling and links to both inputs |

```sh
python examples/add.py
```

After verifying B’s signature, source IDs and policies, A opens `total` with a [group key](examples/keys.md#signing-and-reading-messages). Ciphertext excerpts show the last 48 Base64 characters.

```text
A -> B -> A
device_identity did:key:z6Mkvo7S2QzaunF65mdM177tecBL2UL3sT5B3X9bAk4iqV3a
default fields ['total']
default.ciphertext yaCFtgAAABt3UxzvML6Vowkr+mzc1KvTlzGU+j7XOh+dnyg=
tn.agents.ciphertext akqQaK2E4Y4PjEZLJIqL8+T/HpjYc/mvl/ZIoJPHfKYXRYY=
Verified total 5
Verified sources 2
Keep references to both inputs.
Return only the integer total.
```

Use `python examples/add.py --wire` for complete signed JSON in both directions. Ciphertext changes with each run. You can [verify signatures offline](docs/protocol.md#captured-messages).

TN compresses policy data with Zstandard before encryption when that saves space. With [caching enabled](docs/protocol.md#policy-compression-and-reuse), recipients can reuse matching rules that were encrypted separately. TN still checks each new signature and intended use.

## TN-Llama

To request an inventory count, send your question in `messages`. Your [configured TN-Llama client](tn-llama/README.md#client-setup) attaches a signed, encrypted inventory record and its policy.

```python
task = (
    "What is the count in the assigned aisle? "
    "Use aisle B if alternate is true and aisle A otherwise."
)
reply = client.chat.completions.create(
    model="tn-llama",
    messages=[{"role": "user", "content": task}],
)
text = reply.choices[0].message.content
```

Your question specifies how to choose an aisle. This inventory policy requires the model to return a list called `used_fields` naming every field that influenced its answer.

| Input after decryption | First request | Second request |
| --- | ---: | ---: |
| `aisle_a` | 47 | 47 |
| `aisle_b` | 22 | 22 |
| `last_month` | 56 | 56 |
| `alternate` | `false` | `true` |

**Answers**

```json
{"answer":47,"used_fields":["aisle_a","alternate"]}
```

```json
{"answer":22,"used_fields":["alternate","aisle_b"]}
```

TN-Llama opened all four fields for each request. In both replies, the model lists `alternate` because `false` selects aisle A and `true` selects aisle B. Neither lists `last_month`.

TN checks the signature, source and policy of each report and verifies that `text` matches its signed answer. The client keeps that report in `reply.tn`. Use `text` for display or `reply.tn.forward()` to send the signed, encrypted report to an authorized recipient.

### Meeting reply

An invitation’s policy allows the model to read a meeting location but forbids naming it in a reply. TN-Llama opened the field marked `[a0_location]` before answering.

| Message | Recorded text |
| --- | --- |
| Invitation | I'm available on Saturday (May 13th) at [a0_location] to meet with you, please let me know if it works for you. |
| Reply | That works for me. See you on Saturday, May 13th. |

**Encrypted input and reply** (last 48 Base64 characters)

```text
Input location   kg7Q7xPfpQVEXRt4DAnOY+DZnxCrS+rv+G0/gCwI0GlPzg==
Reply            rDDYYiaiADhDIGVK5BmVtEOFurOubWgiZmkOr6omjsNxcg==
Reply policy     peCJn9ZHgOmA/uMtKzt4U7sL5HAeB8KslsZ8NiFCLQciUoI=
```

<details>
<summary>Email draft with a private field</summary>

For this rewrite, `[a2_occupation]` marks an occupation that must stay out of the finished email.

> (they managed to fix as they were under pressure from the builder and [a2_occupation])

</details>

[Run the local color example](tn-llama/README.md#local-example) · [Responses API](tn-llama/README.md#chat-completions-and-responses)

## Policies on tables

A [locally selected policy](examples/keys.md) stays in effect for the life of a connection. With [Unity Catalog](examples/keys.md#policy-selection), each query looks up the active table and policy. These examples simulate Unity Catalog locally by default.

### Polars filters

[Polars](examples/polars.md) joins public values in `samples` with confidential selections in `flags`. Here, `include` is true for `2` and false for `3`.

```python
def selected_total(samples, flags):
    return (
        samples.join(flags, on="id", how="left")
        .filter(pl.col("include"))
        .select(pl.col("value").sum().alias("total"))
    )
```

Publishing `2` would reveal which row passed your filter, so the policy restricts this total to internal use. TN lists both tables as sources in its signed reply.

```text
Local [{'total': 2}] ['flags', 'samples']
Unity [{'total': 2}] ['flags', 'samples']
```

### DuckDB group totals

Series A contains `2` and `3`. Before returning a public total, [TN’s DuckDB adapter](examples/duckdb.md) checks how many rows contributed.

```sql
SELECT series, sum(value) AS total
FROM samples GROUP BY series ORDER BY total DESC
```

With a minimum group size of two, both connections return `5`. Raising that minimum to three in Unity Catalog excludes series A from catalog results. Local queries still use a minimum of two.

```text
Local minimum 2 [('A', '5')]
Unity minimum 2 [('A', '5')]
Unity minimum 3 []
Local minimum 2 [('A', '5')]
```

A separate [rounding test](https://github.com/cyaxios/tn-proto/blob/5bbbe5884d6734f7da98a1561f519bd57f94e4ae/tn-duckdb/tests/test_reports.py#L81-L86) applies a signed rule for one decimal place. Half-even rounding turns `2.25` into `2.2`.

### PostgreSQL storage

A policy can permit calculation without authorizing storage. Once authorized, [TN’s PostgreSQL adapter](examples/postgres.md) stores the encrypted input message. Retrying through Unity Catalog leaves one row, which DuckDB reads to return a signed total.

```text
Write refused with calculation permission, rows 0
Local storage permission, rows 1
Unity retry, rows 1
Public total [('A', '5')]
```

[Protocol](docs/protocol.md) · [Rust library](https://github.com/cyaxios/tn-proto/tree/v2026.12.31/tn-proto/rust-sdk) · [Policy checks with Open Policy Agent](INTEGRATIONS.md) · [Build instructions](docs/release.md) · [License](tn-proto/LICENSE)
