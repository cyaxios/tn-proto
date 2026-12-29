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

The [`message` function](examples/add.py) places each quoted requirement under `consequences` and calls `sender.create` to encrypt and sign the input.

```python
first, a = message(sender, 2, "left.md", "Return only the integer total.")
second, b = message(sender, 3, "right.md", "Keep references to both inputs.")
```

Both applications run in one process. The example configures B's workflow with the input IDs and expected policies, `a` and `b`. A sends the signed bytes using `forward()`.

```python
expected = {first.snapshot.id: a, second.snapshot.id: b}
work = configure(receiver, sender, expected)
reply = add(work, first.forward(), second.forward())
```

Each input stores its value in an encrypted group called `default`. On `receive`, TN verifies the signature and runs B's check for the expected writer and policy. TN then opens `default` with its [group key](examples/keys.md).

```python
def add(work, first, second):
    left = work.receive(first)
    right = work.receive(second)
    total = left.value + right.value
    return bytes(work.release({"total": total}))
```

The addition carries both source references and policies into `total`. On `release`, B's [reply check](examples/add.py) requires both references and a single integer field named `total`. TN then encrypts and signs the reply. If B includes `left.value` as another field, `release` raises `tn.UseDenied`.

## Encrypted reply

The [signed JSON reply](docs/wire/sum.json) has two encrypted groups. `default` holds the total. `tn.agents` holds the instructions, permitted and excluded uses, consequences, error handling and links to both inputs. TN compresses governance with Zstandard when that saves space, then encrypts it. The writer, group names and field names remain visible.

```sh
python examples/add.py
```

A checks B's signature, the input IDs and both policies before reading the total. The example prints the signer, field names and last 48 Base64 characters of each ciphertext, then the verified result and requirements.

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

The second run reverses the direction to `B -> A -> B`. Each run produces fresh ciphertext. Run `python examples/add.py --wire` for both complete signed replies. [Inspect a captured reply](docs/protocol.md#captured-messages) without the original keys.

A recipient can check the enclosed policies without a network request. With [split governance and caching](docs/protocol.md#policy-compression-and-reuse), TN can reuse matching verified rules without decrypting or decompressing them again. TN still checks each new signature and intended use.

## TN-Llama

TN-Llama runs a model on data supplied in a signed TN message. This chat request carries an encrypted [color sample](docs/wire/swatch.json). The public prompt names the group, `field_001`, that contains the encrypted color. The [local example](examples/llama_chat.py) starts the server and supplies its URL and API key. It [configures `reader`](tn-llama/README.md#recipient-configuration) with the sample, the expected report signer and the permitted use.

Use `with_raw_response` to keep the signed report alongside the text from the same Chat Completions call.

```python
from tn_llama_client.openai import OpenAI

with OpenAI(reader=reader, base_url=url, api_key=key, model="local") as client:
    prompt = "Read field_001 and submit the color as one word. Call exactly one tool and return no prose."
    raw = client.chat.completions.with_raw_response.create(
        model="local", messages=[{"role": "user", "content": prompt}],
    )
    report = raw.http_response.extensions["tn"]
    text = raw.parse().choices[0].message.content
    if not text.isalpha():
        raise ValueError("Expected a single color word")
```

The model calls `decrypt_value` to read `field_001`. TN-Llama checks the destination and the requested group before giving the model the color. TN-Llama signs and encrypts its [report](docs/wire/report.json). The report carries the sample's policy and a reference to its source. The client verifies both, checks the signer and matches the report to this request using a signed digest. The application checks the answer's format separately.

The ciphertext excerpts show the input, the model's report and the policy on that report. The last line shows the text after verification.

```text
field_001.ciphertext ACDvYm3DJDIJwCwYk+YxBHr8sh71uQRrcRLj6qFJWTfdmQ==
default.ciphertext 5xt1tjLLaEOMFU6sNk919s/pYm7fruV4WcVG4VpfaUUBBT8=
tn.agents.ciphertext LSyF0ix2HZzzvMta9yA3aPSmtwqKElg/S+OcSCXSxDgFlaGm
Report text blue
```

To pass the signed report and its policy to another authorized application, send `report.forward()`.

[Run the local example](tn-llama/README.md#local-example) · [Chat Completions and Responses](tn-llama/README.md#chat-completions-and-responses)

## Policies on tables

Each adapter applies a policy to a table operation. The examples select a signed policy [locally or through Unity Catalog](examples/keys.md#policy-selection), which identifies the active version for each table. TN embeds [Open Policy Agent](INTEGRATIONS.md) so an adapter can evaluate rules locally and act on the result.

| Example | Policy | Result |
| --- | --- | --- |
| [Polars](examples/polars.md) | The field used to select rows is confidential. | The adapter returns `2` internally and withholds the public result because it would reveal which row the filter selected. |
| [DuckDB](examples/duckdb.md) | Publish a sum only for a series with enough rows. | Series A totals `5` across two rows. Raising the minimum to three rows removes it from the SQL result. |
| [PostgreSQL](examples/postgres.md) | Storage requires its own permission. | Permission to calculate leaves the table empty. An authorized insert stores the encrypted message once, even after a retry. |

[Protocol](docs/protocol.md) · [Rust library](https://github.com/cyaxios/tn-proto/tree/v2026.12.31/tn-proto/rust-sdk) · [Integration checks](INTEGRATIONS.md) · [Build instructions](docs/release.md) · [License](tn-proto/LICENSE)
