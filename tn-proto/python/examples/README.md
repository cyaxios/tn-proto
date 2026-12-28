# Signed portfolio reports

A caller sends private position values and needs a total in cents. The analyst can read the positions. The caller should receive only the total and a signed reference to the request.

Run these files from this directory with the TN packages installed. Each run creates temporary local keys.

| Task | Example | Result |
| --- | --- | --- |
| Return a total under a configured policy | [python portfolio_reply.py](portfolio_reply.py) | Each peer takes a turn as analyst and returns 3900 cents. |
| Add numeric fields and publish the total | [python portfolio_arithmetic.py](portfolio_arithmetic.py) | Both signed sources and policies follow the sum. |
| Compare and format open balances | [python balance_range.py](balance_range.py) | The range carries the closed account’s policy because its status was tested. |
| Sum eligible accounts | [python eligible_balances.py](eligible_balances.py) | Both tested accounts govern the total of 2400 cents. |
| Filter, group and join signed tables | [Polars queries](polars_guide/README.md) | The same queries run on plain Polars and signed tables. |
| Combine inputs from different writers | [python portfolio_join.py](portfolio_join.py) | The signed report references both source messages. |
| Ask about a signed total | [OpenAI client](model_chat.py) | Chat Completions and Responses return verified text. |
| Prepare a TN-Llama request offline | [python model_request.py](model_request.py) | The client prints the request digest without contacting a server. |

## Signed objects and Python values

A position arrives as a signed `tn.GovernedObject`. After verification and admission, `work.receive` returns a `tn.DataObject` containing the fields this workflow may open. Reading a numeric field through `left.value` yields a `tn.GovernedNumber`. It remembers the signed inputs while Python does the arithmetic. `work.release` signs the result as a `tn.GovernedObject` for the next reader.

[Governed text and numbers](governed_types/README.md) follows the same balance into a formatted statement. This optional example uses the separate `tn-governed` package for `TNString` and `TNNumeric`. It shows which policies survive the conversion to text and when the result becomes an ordinary Python string.

## Policy checks before an integration

A recipient can reconcile a total without permission to copy it into a log. If the next application needs the policies, send the signed publication to its approved destination. If it needs plaintext, put the decision in the adapter that hands over the value.

Read the applicable contracts before implementing the adapter. Check the verified policies against the actual purpose, recipient, operation and fields at runtime. Perform any required transformation or reconciliation before sending. Test that the integration receives nothing when a policy changes or an action fails.

The guide `INTEGRATIONS.md` at the package root uses [eligible balances](eligible_balances.py) to connect an Open Policy Agent decision to a Python display function. [SQLite settlement](#sqlite-settlement-with-open-policy-agent) shows how to verify a required effect inside a transaction.

## Adding governed numbers

Each position in [portfolio_arithmetic.py](portfolio_arithmetic.py) has a numeric field named `value`. The analyst receives both positions in one workflow. The pension policy requires the reviewer to reconcile the total with the ledger. The application performs that comparison after TN verifies the reply.

```python
left = work.receive(first)
right = work.receive(second)
total = left.value + right.value
reply = work.release({"total_cents": total})
```

The field name in the dictionary becomes the name in the signed reply. Use `work.release(total)` for a field named `value`. The workflow supplies the output type, purpose and destination. TN signs the result once and leaves the account fields with the inputs.

Use brackets for other numeric fields, for example `position["quantity"] * position["price_cents"]`. Arithmetic and `sum()` retain the contributing objects. Inspect `total.policies`, `total.sources` and `total.dataset_bindings` before publication. For comparisons, pass a function to the workflow as shown below. Outside a tracked calculation, conversion of governed numbers to plain numbers raises `TypeError`. If an input changes, recalculate. Inputs must share a session and primary group.

`get()` returns ordinary Python data. Use it when the application needs plaintext. Reading plaintext before the calculation loses its source links. Use [explicit derivation](portfolio_join.py) to name additional signed inputs when assembling an output yourself.

## Comparing balances and formatting the result

An open savings account holds $24.00. An open checking account holds $15.00. A closed reserve account holds $50.00. The [range report](balance_range.py) uses cents so the difference stays exact.

```python
def balance_range(accounts):
    cents = [row.balance for row in accounts if row.status.strip().casefold() == "open"]
    if len(cents) < 2:
        raise ValueError("A range requires at least two open accounts")
    dollars, remainder = divmod(max(cents) - min(cents), 100)
    return {"range": f"${dollars}.{remainder:02d}"}


reply = work.release(balance_range, accounts)
```

The reviewer receives `{"range": "$9.00"}`. Reopening the reserve account would change the answer to $35.00. Its status helped determine the range, so the report carries all three account policies. The reviewer verifies the source IDs and policies alongside the answer.

## Python operations and policy tracking

| Python code | How TN keeps the inputs |
| --- | --- |
| `total += amount.value`, `divmod(total, 100)`, `flags.value & mask.value`, `round(rate.value, 2)` | The numeric results carry the source records. Augmented assignment rebinds the local variable. |
| `name.label.strip().upper() + suffix.text`, `name.label[:limit.value]` | A `tn.GovernedString` keeps the policies on the text and any signed arguments. |
| `min`, `max`, `sorted`, `any`, `all`, comparisons and f-strings | Run the function through `work.release` so TN records reads even when Python discards intermediate values. |
| `labels = row.labels`, then `labels.append("review")` | During a calculation, list and dictionary fields are local copies. Return the edited copy to include it in the report. |

A calculation can return nested dictionaries, lists and tuples. TN signs one result with the combined policies and source links. Tuples become JSON arrays. Use a dictionary for named output fields. A single value uses the field `value`.

Keep reads and decisions inside the synchronous function. Python strings, booleans and containers taken out of the function have no independent policy tracking. For libraries that require exact Python numbers, call `row.get("amount")` inside the function. Outside a calculation, publish expressions made from governed fields. The SDK checks input revisions and destination restrictions before signing. Expanded results use a 64 MiB allocation budget and a nesting limit of 64 levels.

## Filtering accounts

An eligibility flag affects the total even when the account contributes no money. In [eligible_balances.py](eligible_balances.py), both account policies travel with the total. Only the eligible balance contributes to the sum.

```python
def eligible_total(accounts):
    return sum(account.balance for account in accounts if account.eligible)


reply = work.release(eligible_total, accounts)
```

Pass the function itself so TN sees the conditions Python evaluates. The same function works on ordinary Python records. For an inline calculation, use `work.release(lambda: sum(a.balance for a in accounts if a.balance > limit.value))`. Brackets work for field names that overlap with SDK attributes.

If all accounts fail the test, the signed zero carries the tested inputs. An empty list supplies no signed evidence, so the workflow refuses a bare zero. TN records field lookups, including a missing flag in `getattr(account, "eligible", False)`. Short-circuited conditions that never run add no inputs.

TN tracks signed objects. When a balance and flag share a record, the record contributes one source. With separately signed flags and balances, a failed flag contributes its own source and the unread balance stays out. All contributing inputs must share a session and primary group.

Keep the calculation synchronous. Evaluate conditions inside the function, including any helper calls. TN also records explicit plaintext reads such as `get()` during the call. A cached Python Boolean or a prefiltered list cannot identify the records that shaped it. Keep the signed inputs for repeated calculations.

## Request handling

[The setup](_portfolio.py) assigns each peer a signing identity, grants group access and configures decisions. The handler receives a workflow bound to those decisions.

```python
work = analyst.workflow(receive="analysis", release="report")
reply = handle(work, request.forward())
```

In [`handle`](portfolio_reply.py), `work.receive` verifies the message and applies the configured decision before opening the positions. The application computes the total. `positions.derive` builds a new working value containing only the supplied fields. It retains the policies, catalog bindings and signed source references. Unopened groups stay with the input.

`work.release` applies the configured rule and the handler’s request check before signing. The output type names the report. The rule checks which fields it contains. TN handles encryption, governance compression and any configured local policy reuse. The application transports the bytes.

## Publication choices

| When | Call |
| --- | --- |
| Originating a signed value | `session.create(fields, policy)` |
| Relaying an unchanged publication | `data.forward()` |
| Returning a linked result | `data.derive(kind, fields, inputs=[other])`, then `work.release(result)` |
| Creating groups under the same policies and catalog bindings without source links | `data.policy_output(kind, groups)` |

Receive all inputs to `derive` in the same session. Local edits keep the last signed source. Release the edits first if the report must reference that version.

## SQLite settlement with Open Policy Agent

A retry should return the original receipt. The [settlement service](governed_outbox.py) needs the sale ID for that lookup. A new credit also requires storing the ID and amount as plaintext. The signed TN policy spells out both uses.

Run `python governed_outbox.py` with OPA 1.x on `PATH` or set `TN_OPA` to its executable. The service runs [local Rego rules](governed_outbox.rego) with `opa eval`. The rules receive the authenticated policy reference, application, purpose, destination, operation and column mapping. The request to OPA omits the actual sale ID and amount.

| When | Required decision | Effect |
| --- | --- | --- |
| TN admits the sale | Lookup by `sale_id` | SQLite can check for a prior credit. A retry of the same signed sale returns the stored receipt. |
| A new credit is due | Insert `sale_id` and map `amount` to `credited`, with `reconcile_credit` | The service reads the stored credit back and compares both fields before commit. A mismatch rolls back the entire transaction. |

The Rego rule names the reviewed TN policy reference. Changing the contract requires reviewing the grants against the new terms. OPA evaluates the Rego rules, so editing the Markdown alone cannot grant access. Missing OPA, an undefined decision or an unsupported action stops the operation. The service configuration determines which database file represents the local settlement ledger.

Run `python -m tn.review governed_outbox.py`. The two findings identify the plaintext lookup and insert. Check each against its Rego grant and the code that carries out the required action. The signed receipt has a separate destination and release decision.

## Model transport

For an application that uses the OpenAI Python SDK, [configure the TN-Llama client](../../../tn-llama/README.md) once per signed input. The client submits the request and verifies the report in one call.

Use `GovernedLlamaClient.submit_model` for an HTTP request or `build_model_request` for an application-managed transport. Pass the encrypted response to a configured `NativeOutputReader.open` for verification and admission. Keep private fields inside the signed object. The prompt travels separately.
