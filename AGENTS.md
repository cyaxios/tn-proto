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

## Integration review

Start at each HTTP request or response, prompt, database query, file, queue, cache and log. Trace every field back through aliases, helpers, serialization and selection decisions. Check that edits copied from other records include those sources.

| Source | Ordinary data to trace | Path for continued governed use |
| --- | --- | --- |
| TN object | `get()`, `data`, `groups`, inspection results | Keep the admitted object or publish a linked result. |
| TN-Llama | `output_text`, `choices[0].message.content` | Use the admitted report in `raw.http_response.extensions["tn"]` with `with_raw_response`. Keep private fields out of prompts. |
| TN DuckDB | `result.fetchall()` | Send `bytes(result)` to its approved audience. |
| TN Polars | The table from `evaluate_release()` | Use `release_tn()` for a governed report. |
| `tn_governed` | `reveal()` | Keep the governed value until the approved display step. |

`data` and `groups` are live views. Copying a field into an ordinary Python variable gives that variable no independent policy tracking. Converting it to JSON or bytes preserves only the value.

For each plaintext use that crosses a boundary, cite the policy authorizing those fields for that purpose and destination. Verify required actions and their timing. Withhold the output if evidence is missing. For OPA integrations, check that the rule applies to the verified policy reference, purpose, destination, operation and fields. Require a valid decision before passing plaintext to the integration. Reject unknown actions and verify required effects before commit.

In `governed_outbox.py`, trace the sale ID lookup and stored credit to the separate grants in `governed_outbox.rego`. Test a signed policy that the receiver expects but the rules do not cover. Confirm that SQLite receives no sale ID. Also test a lookup-only grant and a reconciliation failure.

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
