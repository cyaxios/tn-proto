# TN-Proto

TN-Proto is a protocol for sending data with the rules that govern its use. When an application calculates a sum, the recipient can check who signed the result, which messages supplied the numbers and which rules still apply to the sum. A rule can specify the calculation itself, the fields in the reply or where the result may go.

[Installation](docs/install.md) · [Keys](examples/keys.md) · [Wire format](docs/protocol.md#wire-format) · [TN-Llama](#tn-llama) · [Downloads](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31)

## A signed sum

Application A sends B the numbers `2` and `3` in separate messages. Each number has a Markdown policy. The policy on `2` requires an integer total. The policy on `3` requires references to both inputs.

<details>
<summary>Markdown policy on the first input</summary>

```markdown
## number
### instruction
Add this value to the other input.
### use_for
A sum for the application that sent the inputs.
### do_not_use_for
Sharing individual values.
### consequences
Return only the integer total.
### on_violation_or_error
Withhold the result.
```

</details>

The [key setup](examples/keys.md) gives A (`sender`) and B (`receiver`) separate signing identities. The example's [`message` function](examples/add.py) builds the policies in memory under the names `left.md` and `right.md`. It puts each quoted requirement under `consequences` and returns the signed, encrypted input and its policy.

```python
first, a = message(sender, 2, "left.md", "Return only the integer total.")
second, b = message(sender, 3, "right.md", "Keep references to both inputs.")
```

The example's [`configure` function](examples/add.py) sets up B's workflow with each input's signed ID (`snapshot.id`) and its expected policy (`a` or `b`). A sends the signed bytes using `forward()`.

```python
expected = {first.snapshot.id: a, second.snapshot.id: b}
work = configure(receiver, sender, expected)
reply = add(work, first.forward(), second.forward())
```

A group contains fields that TN encrypts together. Each input has a `default` group containing the number. On `receive`, TN verifies the signature and runs B's check for A's identity and the expected policy. TN then opens `default` with its [group key](examples/keys.md).

```python
def add(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total": total}))
```

Both values carry their policies and source references into `total` when added. On `release`, B's [reply check](examples/add.py) requires both references and a single integer field named `total`. TN encrypts and signs the reply with both policies. If B includes `left.value` as another field, `release` raises `tn.UseDenied`.

## Encrypted reply

The [signed JSON reply](docs/wire/sum.json) has two encrypted groups. `default` holds the total. `tn.agents` holds the instructions, permitted and excluded uses, consequences, error handling and links to both inputs. TN uses Zstandard to compress this policy information before encryption when that saves space. The writer, group names and field names remain visible.

```sh
python examples/add.py
```

A checks B's signature, the input IDs and both policies before reading the total. The example prints the signer's public identity (`device_identity`), field names and last 48 Base64 characters of each ciphertext, then the verified result and requirements.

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

The second run reverses the direction to `B -> A -> B`. Each run produces fresh ciphertext. Run `python examples/add.py --wire` for both complete signed replies. [Verify a captured reply's signature](docs/protocol.md#captured-messages) without the decryption keys.

A recipient can check the enclosed policies without a network request. When the sender [encrypts reusable rules separately](docs/protocol.md#policy-compression-and-reuse), a recipient with caching enabled can reuse verified rules without decrypting or decompressing them again. TN still checks each new signature and intended use.

## TN-Llama

For an email rewrite, `task` contains the draft and the requested reply format. The draft uses placeholders for names and an occupation. During [setup](tn-llama/README.md#chat-completions-and-responses), the application supplies a signed message with the encrypted values and policy. The SDK attaches it to the request.

```python
reply = client.chat.completions.create(
    model="tn-llama",
    messages=[{"role": "user", "content": task}],
)
text = reply.choices[0].message.content
```

The SDK verifies the signature, source and policy, then attaches the report as `reply.tn`. Use `text` for display and `reply.tn.forward()` for the signed, encrypted reply.

In CODASPY email test `peep-3505`, `[a2_occupation]` stands for an occupation the policy permits as context but forbids disclosing. In the recorded exchange, TN-Llama opened only the two name fields.

| Email | Verbatim excerpt |
| --- | --- |
| Draft | (they managed to fix as they were under pressure from the builder and [a2_occupation]) |
| Recorded reply | (they managed to fix as they were under pressure from the builder and ) |

The reply omits the occupation. The trailing “and” still needs editing.

A replay with fresh keys produced these ciphertext excerpts from the input and forwarded reply. Each shows the last 48 Base64 characters.

```text
Occupation     mSecjsV3Wondu5ehKKLOwGkO670bzd8SOFsu5kounYY9A4A=
Email reply    SafhDo+L7wvDR7WFMqP5vOmLCx05ov+Qg/DoQNbujBKJXw==
Reply policy   SKvZ2O3qJ+Nis5lRj6gSLAdMCGIJ+BVTPp1e63SAX0cTJmUQ
```

[Run the local color example](tn-llama/README.md#local-example) · [Responses API](tn-llama/README.md#chat-completions-and-responses) · [Policy change in a running server](tn-llama/README.md#codaspy-policy-change)

## Policies on tables

A table can have a policy on the fields used to select rows. Each example can [select the policy locally or ask Unity Catalog](examples/keys.md#policy-selection) which version applies to the table. The examples simulate the catalog locally by default. TN applies the selected policy to the query or write.

| Example | Policy | Result |
| --- | --- | --- |
| [Polars](examples/polars.md) | The field used to select rows is confidential. | Polars computes an internal sum of `2`. TN-Polars withholds the public result because it would reveal which row the filter selected. |
| [DuckDB](examples/duckdb.md) | Publish a sum only for a series with enough rows. | Series A totals `5` across two rows. Raising the minimum to three rows removes it from the SQL result. |
| [PostgreSQL](examples/postgres.md) | Storage requires its own permission. | Permission to calculate leaves the table empty. An authorized insert stores the encrypted message once, even after a retry. |

[Protocol](docs/protocol.md) · [Rust library](https://github.com/cyaxios/tn-proto/tree/v2026.12.31/tn-proto/rust-sdk) · [Policy checks with Open Policy Agent](INTEGRATIONS.md) · [Build instructions](docs/release.md) · [License](tn-proto/LICENSE)
