# A TN message from creation to receipt

A JSON field such as `{"message": "Hello, world!"}` tells an application what to display. A service accepting that field from another system also needs to know who sent it, which uses the policy permits and which fields this service may read. TN packages the data and the rules in a signed **publication**. The application transports that publication as bytes.

## Signed messages

A **group** collects fields that share access keys. Here the greeting belongs to `messages`. TN places its policy in a separate group called `tn.agents`. An application can examine the policy before opening the greeting.

The writer signs the publication. The governing authority supplies its contract. One local session fills both roles here, so the reader knows the writer and has an approved copy of the rules. The reader supplies a **use** consisting of the application name, purpose and operation. It compares the signed contract to the policy it trusts for that use.

The `hello.message` heading selects the object type. Its five sections describe what to do, permitted and excluded uses, consequences and the response to an error.

```python
import tn

rules = """## hello.message
### instruction
Read and display the greeting.
### use_for
The configured greeting workflow.
### do_not_use_for
Other uses.
### consequences
Review a refused operation.
### on_violation_or_error
Stop the operation.
"""

with tn.Session(rules, groups=["messages"]) as session:
    policy = session.policy("hello.message")
    use = tn.UseContext("hello-service", "greeting", "read")

    def accept(ctx):
        return (
            ctx.writer == session.did
            and ctx.object_type == "hello.message"
            and ctx.use_context == use
            and len(ctx.policies) == 1
            and ctx.policies[0].matches_contract(policy)
        )

    source = session.create({"message": "Hello, world!"}, policy, group="messages")
    wire = source.forward()
    received = session.receive(wire, use=use, groups=["messages"], decide=accept)
    print(received.get("message"))
```

`source` is a `tn.DataObject` with a signed snapshot. `forward()` returns the bytes of that publication. On receipt, TN verifies the signature and group bindings, obtains the signed policy and calls `accept`. Only after admission can the session open the requested group with its keys. The final line prints `Hello, world!`.

Inside the same `with` block, repeat the `receive` call, changing only `use=use` to `use=tn.UseContext("hello-service", "research", "read")`. The same bytes and keys now produce `tn.UseDenied`. The callback compares the requested use with the greeting use it expects. [Separate peers](keys.md#separate-peers) use the same checks with distinct writers.

## Wire format

The wire is a UTF-8 JSON object. Append this code after the original `with` block to verify the publication and inspect its public field names without decrypting either group.

```python
import json

obj = tn.GovernedObject.parse(wire)
row = obj.envelope
summary = {
    "event_type": row["event_type"],
    "tn_sealed": row["tn_sealed"],
    "fields": {g: sorted(row[g]["field_hashes"]) for g in obj.group_names},
}
print(json.dumps(summary, indent=2))
```

This is the printed summary. The wire stores each group directly under its own name.

```json
{
  "event_type": "hello.message",
  "tn_sealed": 1,
  "fields": {
    "messages": [
      "message"
    ],
    "tn.agents": [
      "consequences",
      "do_not_use_for",
      "instruction",
      "on_violation_or_error",
      "policy",
      "release_context",
      "use_for"
    ]
  }
}
```

| Envelope fields | Meaning |
| --- | --- |
| `device_identity`, `row_hash`, `signature` | `device_identity` names the writer. The writer signs the row hash, which serves as the publication ID `obj.id`. |
| `event_id`, `event_type`, `timestamp` | Identify the event, its signed object type and its recorded time. |
| `tn_sealed`, `tn_aad` | The marker identifies a sealed message. The labels in `tn_aad` bind each group to the event, writer, object type, policy reference and governing authority. |
| `messages`, `tn.agents` | Each block has a `ciphertext` string and a `field_hashes` map of field names to keyed checks on their values. |

The writer, policy reference, group names and field names are visible. Choose names that do not disclose private values. The greeting and the five rule texts are encrypted. The `policy` field identifies the contract. The `release_context` on this first publication records its creation.

Parsing verifies the publication. The application still needs to admit it for the intended use before reading its contents. Choose the transport according to the application.

| Task | SDK operation |
| --- | --- |
| Send a signed snapshot as a request body | `bytes(obj)` |
| Write the publication to a file or binary stream | `obj.write(path)` and `tn.GovernedObject.read(path)` |
| Relay an unchanged working record | `received.forward()` preserves the original signed bytes. |
| Return a calculated value | `bytes(work.release(result))` signs a new reply with the configured workflow. |

The [Rust parser](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-proto/crypto/tn-core/src/governed/object.rs) and [cross-language fixture test](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-proto/python/tests/test_governed_wire_fixture.py) cover the envelope and signed examples.

## Captured messages

Run this code from the repository root to verify the signatures and inspect the public field names in the [sum](wire/sum.json), the [model input](wire/swatch.json) and the [model report](wire/report.json).

```python
from pathlib import Path
import tn

for name in ("sum", "swatch", "report"):
    message = tn.GovernedObject.read(Path("docs/wire") / f"{name}.json")
    print(message.object_type, message.group_names)
    for group in message.group_names:
        if group != "tn.agents":
            print(group, sorted(message.envelope[group]["field_hashes"]))
```

```text
sum ['default', 'tn.agents']
default ['total']
sample ['field_001', 'tn.agents']
field_001 ['color']
report.generated ['default', 'tn.agents']
default ['report_html', 'request_digest']
```

The signature covers the group names, field hashes and ciphertext. A reader still needs an independent reason to trust the signer. The examples create temporary keys for each run. To read the values, run [addition](../examples/add.py) or [the local model](../tn-llama/README.md#local-example) while the applications hold those keys.

## Signed replies

In [the addition example](../examples/add.py), the input numbers carry their source references through addition. Releasing the total creates a new signed message. Its `tn.agents` group contains `source_lineage` for both input messages, the policies that apply to the result and the context in which it was released. The original sender checks the reply against the expected writer, input IDs and policies.

For a filter, pass the calculation itself to `work.release`, as in [eligible balances](../tn-proto/python/examples/eligible_balances.py). TN can then track eligibility checks even for accounts left out of the sum. A call to `get()` returns ordinary Python data. Passing a total already calculated from plain numbers outside the workflow loses those source links.

## Policy compression and reuse

By default, the SDK compresses governance with Zstandard before encryption. The message carries its rules and the cache is off. For repeated policies, set these environment variables on both peers before creating sessions.

| Setting | Effect |
| --- | --- |
| `TN_GOVERNANCE_LAYOUT=split` | The writer seals the five rule texts separately from the publication-specific bindings. Both sections travel in the message. |
| `TN_GOVERNANCE_CACHE=on` | The reader keeps verified governance in memory. A compatible writer can reuse sealed rules for the same keys and recipients. |

A repeat of the same signed publication can reuse its verified governance. A newly signed publication has its own binding. With split delivery and a matching sealed rule section, the reader can skip decryption and decompression of those rules while checking the new binding. The built-in BTN publisher supports this reuse. With inline delivery, opening fresh governance is still necessary even when its policy matches.

A miss uses the enclosed rules. Neither layout needs a network lookup. Each receipt still requires a use decision. A configured [catalog](../tn-catalog/README.md) resolves a signed dataset edition when an application requests one.

## Policy enforcement

The policy text describes the obligation. An application or adapter must implement it. For instance, the [DuckDB example](../tn-duckdb/README.md) applies a minimum group size before returning public totals. The adapter supplies the signed terms and query context to TN's embedded Open Policy Agent evaluator, then applies the required aggregation rule.

For a new destination, identify the exact fields and action, check the applicable contracts and test what the destination actually receives. The [integration guide](../INTEGRATIONS.md) includes a SQLite example that verifies the stored credit before commit.
