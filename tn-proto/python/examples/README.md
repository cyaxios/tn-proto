# Signed portfolio reports

A caller sends private position values and needs a total in cents. The analyst can read the positions. The caller should receive only the total and a signed reference to the request.

Run these files from this directory with the TN packages installed. Each run creates temporary local keys.

| Task | Example | Result |
| --- | --- | --- |
| Return a total under a configured policy | [python portfolio_reply.py](portfolio_reply.py) | Each peer takes a turn as analyst and returns 3900 cents. |
| Add numeric fields and publish the total | [python portfolio_arithmetic.py](portfolio_arithmetic.py) | Both signed sources and policies follow the sum. |
| Sum eligible accounts | [python eligible_balances.py](eligible_balances.py) | Both tested accounts govern the total of 2400 cents. |
| Filter, group and join signed tables | [Polars queries](polars_guide/README.md) | The same queries run on plain Polars and signed tables. |
| Combine inputs from different writers | [python portfolio_join.py](portfolio_join.py) | The signed report references both source messages. |
| Ask about a signed total | [OpenAI client](model_chat.py) | Chat Completions and Responses return verified text. |
| Prepare a TN-Llama request offline | [python model_request.py](model_request.py) | The client prints the request digest without contacting a server. |

## Signed objects and Python values

A position arrives as a signed `tn.GovernedObject`. After verification and admission, `work.receive` returns a `tn.DataObject` containing the fields this workflow may open. Reading a numeric field through `left.value` yields a `tn.GovernedNumber`. It remembers the signed inputs while Python does the arithmetic. `work.release` signs the result as a `tn.GovernedObject` for the next reader.

[Governed text and numbers](governed_types/README.md) follows the same balance into a formatted statement. This optional example uses the separate `tn-governed` package for `TNString` and `TNNumeric`. It shows which policies survive the conversion to text and when the result becomes an ordinary Python string.

## Adding governed numbers

Each position in [portfolio_arithmetic.py](portfolio_arithmetic.py) has a numeric field named `value`. The analyst receives both positions in one workflow. The pension policy requires the reviewer to reconcile the total with the ledger. The application performs that comparison after TN verifies the reply.

```python
left = work.receive(first)
right = work.receive(second)
total = left.value + right.value
reply = work.release({"total_cents": total})
```

The field name in the dictionary becomes the name in the signed reply. Use `work.release(total)` for a field named `value`. The workflow supplies the output type, purpose and destination. TN signs the result once and leaves the account fields with the inputs.

Use brackets for other numeric fields, for example `position["quantity"] * position["price_cents"]`. Arithmetic and `sum()` retain the contributing objects. Inspect `total.policies`, `total.sources` and `total.dataset_bindings` before publication. For comparisons, pass a function to the workflow as shown below. Conversion of governed numbers to plain numbers raises `TypeError`. If an input changes, recalculate. Inputs must share a session and primary group.

`get()` returns ordinary Python data. Use it when the application needs plaintext. Arithmetic on those plain values cannot track inputs. Use [explicit derivation](portfolio_join.py) to name additional signed inputs when assembling an output yourself.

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

## Model transport

For an application that uses the OpenAI Python SDK, [configure the TN-Llama client](../../../tn-llama/README.md) once per signed input. The client submits the request and verifies the report in one call.

Use `GovernedLlamaClient.submit_model` for an HTTP request or `build_model_request` for an application-managed transport. Pass the encrypted response to a configured `NativeOutputReader.open` for verification and admission. Keep private fields inside the signed object. The prompt travels separately.
