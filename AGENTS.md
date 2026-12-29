# TN Python development and review

`amount = sale.get("amount")` gives Python a number. Sending that number in an HTTP request gives the next service the number alone. A signed receipt in the same request covers its own contents. An extra JSON field, header or log entry needs its own review.

## Calculations and publication

Read the policies for the input fields and intended use before writing the calculation. Implement their instructions, including any transformations, thresholds, reconciliation and error handling. Verify the expected writer, policy, groups and use when admitting each message. Configure the output type, recipient, purpose and release checks on the workflow.

For arithmetic, use `total = left.value + right.value`. Both inputs follow the result. For filters, comparisons, formatting or plain Python reads, pass the function and the admitted records to the workflow.

```python
def eligible_total(accounts):
    return sum(account.balance for account in accounts if account.eligible)


reply = work.release(eligible_total, accounts)
```

With `work.release(eligible_total(accounts))`, Python computes the total before TN starts tracking. Passing the function itself lets TN record each eligibility check, including false ones. Keep the synchronous calculation free of external writes. Release checks apply to the returned result after the calculation runs.

Send `bytes(reply)` to the configured recipient. Verify the signed sources, policies and permitted fields on receipt. Use `data.forward()` for an unchanged publication. For explicit `derive`, include every additional contributor in `inputs=`. A fresh `session.create` or `policy_output` cannot reconstruct missing source links.

## Policy enforcement for integrations

Follow [Applying TN policies at application boundaries](INTEGRATIONS.md) before writing an integration. At build time, map each policy term to the code that implements it and a test that observes the effect. Put the check in the adapter so retries, bulk operations and fallback paths use it too.

Use the existing TN adapter when it covers the operation. For a SQLite ledger with a signed receipt, configure `tn.sqlite.Outbox` once and call `ledger.apply(request)`. For new adapters, use `tn.policy.OpaEvaluator` and `PolicyGate` from the SDK. Compile approved Rego at build time with `python -m tn.opa_build`. Keep evaluator subprocesses, policy fetching and JSON decision parsing out of request handlers.

At runtime, use the admitted object's policies, including those of inputs used only for filtering. Match the actual operation, fields, purpose and configured destination against independently approved rules. Check every applicable contract. Stop on missing authority, an unavailable decision or unsupported actions. Complete prerequisites before sending data and verify transactional effects before commit.

## Integration review

Start at each HTTP request or response, prompt, database query, file, queue, cache and log. Trace every field back through aliases, helpers, serialization and selection decisions. Check that edits copied from other records include those sources.

| Source | Ordinary data to trace | Path for continued governed use |
| --- | --- | --- |
| TN object | `get()`, `data`, `groups`, inspection results | Keep the admitted object or publish a linked result. |
| TN-Llama | `output_text`, `choices[0].message.content` | Keep the verified report in `reply.tn`. Use `reply.tn.forward()` to send its signed bytes to an authorized recipient. Keep private fields out of prompts. |
| TN DuckDB | `result.fetchall()` | Send `bytes(result)` to its approved audience. |
| TN Polars | The table from `evaluate_release()` | Use `release_tn()` for a governed report. |
| TN PostgreSQL and Supabase | Query results and display strings | Store sealed publications through `Postgres.store`. Use the governed result for onward transfer. |

`data` and `groups` are live views. Copying a field into an ordinary Python variable gives that variable no independent policy tracking. Converting it to JSON or bytes preserves only the value.

For each handoff, cite the terms that authorize it. A lookup, an insert and a log entry are separate uses. For OPA, verify that the application checks the decision and executes the required actions. A successful evaluator exit does not establish permission.

Test a signed contract the application expects but the rules do not cover. Check that the destination receives nothing. Where a lookup is allowed and storage is refused, verify that the lookup works and no write occurs.

## Review command

```sh
python -m tn.review --json --sink partner.export src/
```

Replace `src/` with the application path. Repeat `--sink` for custom calls. From a source checkout, `python -I tn-proto/python/tn/review.py src/` runs without installing TN.

| Finding | Review question |
| --- | --- |
| TN001 | Which policy permits this plaintext at this destination? |
| TN002 | Should this working value be published before transfer? |
| TN003 | Was an input extracted before tracking began? |
| TN004 | Does the derived or edited object include every contributing source? |

The checker parses each Python file independently without running it. Exit codes are 0 for no matches, 1 for findings and 2 for scan errors. Check cross-file calls, mutable aliases, dynamic dispatch, indirect control flow and unrecognized destinations manually. A clean scan cannot establish authorization.

Report the read and integration locations, policy evidence, required change and regression test. Test excluded inputs, an unauthorized destination and failure of a required action. Verify that refused operations leave no plaintext side effects.
