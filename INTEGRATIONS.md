# Applying TN policies at application boundaries

A balance total can appear on a reviewer's screen, in a database and in a debug log. Each destination receives the same number. Permission to display it for reconciliation says nothing about retaining a copy in a log.

**Before passing plaintext to another component, check that every applicable policy permits the exact use. Complete each required action at the time the policy specifies.** Put this check in the adapter or handler that owns the operation so every caller takes the same path.

## Choosing what to pass

For another TN application, keep the policies with the result. `reply = work.release(eligible_total, accounts)` tracks the eligibility checks and signs the result. Send `bytes(reply)` to the configured recipient. Keep external calls outside the calculation because TN checks the result after the function returns.

For a plaintext integration, trace the read to the call. `report.get("value")` produces a number with no independent policy tracking. Check model text, materialized rows, query parameters and headers too. A lookup and a write need separate decisions even on the same connection.

## Translating the policy into behavior

At build time, map each signed instruction to code and a test. Include inputs that affect selection. In `eligible_balances.py`, the excluded account contributes its policy because its eligibility helped determine the total.

| Signed term | Application behavior |
| --- | --- |
| Include only eligible balances | Evaluate eligibility inside the tracked calculation. |
| Withhold individual balances and flags | Construct the outgoing data from the total alone. |
| Reconcile before distribution | Compare the total with the trusted ledger before displaying it. |
| Withhold on error | Stop the call on a mismatch or an unavailable decision. |

At runtime, TN authenticates the message. Check the writer, contracts, groups, use and source IDs during admission. For each plaintext handoff, check the actual purpose, destination, operation and fields. Open Policy Agent (OPA) can make that decision using rules you write in Rego. Your application performs the required actions. OPA cannot infer them from Markdown.

## Choosing the adapter

When a report includes only eligible accounts, changing an eligibility flag changes the total. Both the balances and the eligibility table contribute policy. Keep the SQL or Polars expression in the application. Give the adapter the signed sources and the intended use.

| Application call | What TN checks or performs |
| --- | --- |
| `catalog.resolve(session, datasets, use)` | Checks the active Unity assignment, issuer and eligible use. Verifies the sealed source against the signed edition. |
| `con.sql(query)` | Checks the signed metric for each table before DuckDB receives rows. Applies the strictest public minimum, key checks, rounding and credits. |
| `frame.release_tn(...)` | Evaluates the policies of output and selection columns, including filters and join keys. Preserves the signed sources. |
| `client.responses.create(...)` | TN-Llama checks the requested sections, tools and attribution. The client checks the signed request digest. `reply.output_text` holds the approved text and `reply.tn` holds the verified report for onward use. |
| `ledger.apply(request)` | Checks lookup and storage separately and reconciles the saved request, row and receipt before commit. |

Each adapter uses TN's local Rust evaluator. The approved rules describe the actions the adapter can perform. An unsupported parameter, missing action or evaluation error stops that operation. A configured Unity connection looks up the current assignment. Evaluating a rule alone never fetches data.

## Using a TN adapter

For a SQLite credit ledger, start with `governed_outbox.py`. The compiled rules ship with the example. Configure the trusted writer, contract, database path, field mapping and receipt recipient once. The worker passes the signed request directly to the ledger.

```python
with open_ledger(session, path, session.did, policy) as ledger:
    receipt = ledger.apply(request)
```

The local exercise has one identity in both roles. For separate peers, supply the trusted sender's DID. The adapter checks the lookup before giving SQLite an ID. On a new sale it checks the insert and runs the required `verify_stored_fields` action before commit. A retry can return an existing receipt without inserting a second row.

Polars and SQLite use the same Rust evaluator. Polars supplies the columns and row selection that shaped the result. SQLite supplies the mapped fields for each statement it owns. The evaluator reuses compiled modules, gives each decision fresh memory and refuses unsupported host functions. It never fetches a policy or runs an external process during evaluation.

## A rule for a local review screen

Suppose the policy owner approves displaying the reconciled total on a local review screen. Bind that name to the actual screen in trusted configuration. A caller must never be able to substitute a different destination.

For a custom adapter, use `tn.policy.PolicyGate`. The gate evaluates each contributing contract and requires the exact actions your adapter implements. This screen implements `reconcile` by comparing the approved total to the ledger. A missing contract, an unexpected action or a failed comparison must prevent display.

Work in a disposable copy of `tn-proto/python/examples/`. Put the following rule in `review.rego`. The account policies share a content hash but have distinct references. Match each authority, full reference and revision against the approved configuration.

```rego
package tn.review

import rego.v1

default decision := {"allow": false, "reason": "unapproved display"}

decision := {"allow": true, "reason": "local review", "actions": [{"action": "reconcile"}]} if {
    [input.authority, input.policy, input.revision] in data.reviewed
    input.application == "accounts"
    input.purpose == "review"
    input.operation == "display"
    input.destination == "local-review-screen"
    input.columns == {"value": "total_cents"}
}
```

Use Python 3.12 with TN installed. The build step requires OPA 1.x on `PATH` or its executable in `TN_OPA`.

```sh
python -m tn.opa_build review.rego --entrypoint tn/review/decision
```

Review the compiled `review.wasm` and keep its printed digest with the trusted deployment settings. The example below reads that approved pin from `REVIEW_WASM_SHA256`. Never derive the pin from a received module.

## Enforcing the decision

Add the following functions above `exchange` in `eligible_balances.py`. The local reviewer issues the account contracts before receiving the total. For production, supply the approved contracts from trusted configuration and verify the incoming source IDs and complete policy set during admission.

```python
import json
import os
from tn.policy import OpaEvaluator, PolicyGate


def review_gate(approved):
    identities = [[p.governed_by, p.policy_ref, p.revision_id] for p in approved]
    evaluator = OpaEvaluator.from_file(
        "review.wasm", sha256=os.environ["REVIEW_WASM_SHA256"],
        entrypoint="tn/review/decision",
        data=json.dumps({"reviewed": identities}).encode(),
    )
    use = tn.UseContext("accounts", "review", "reconcile")
    return PolicyGate(evaluator, use, "local-review-screen")


def display_total(gate, report: tn.DataObject, ledger_cents, show_total):
    if report.object_type != TOTAL or report.has_unreleased_changes:
        raise tn.UseDenied("Expected an unchanged signed total")
    gate.require(report.policies, "display", {"value": "total_cents"}, actions=("reconcile",))
    total = report.get("value")
    if type(total) is not int or type(ledger_cents) is not int or total != ledger_cents:
        raise tn.UseDenied("Reconciliation failed")
    show_total(total_cents=total)
```

Inside `exchange`, set `gate = review_gate(expected.values())` immediately after defining `expected`. Never construct the approved list from the incoming report.

The application calls `display_total(gate, result, ledger_cents, show_total)` with its configured screen. Let errors stop the display. Printing the total on failure would disclose it through a different destination.

## Verifying enforcement

In `exchange`, replace the final comparison and print with this test. It records what the screen receives for a correct ledger and a ledger that differs by one cent.

```python
calls = []
display_total(gate, result, ledger_cents, lambda **fields: calls.append(fields))
assert calls == [{"total_cents": 2400}]

calls.clear()
try:
    display_total(gate, result, ledger_cents + 1, lambda **fields: calls.append(fields))
except tn.UseDenied:
    assert calls == []
else:
    raise AssertionError("Expected the discrepancy to stop the display")
```

Run `python eligible_balances.py` from the copy. Both reviewers should finish without output. For additional refusal tests, keep the approved data fixed and vary the excluded account's policy or the destination. Repeat with an incorrect module pin. Check that the screen receives no calls.

For database writes, verify required effects inside the transaction and roll back on failure. For an email, prompt or HTTP request, complete all prerequisites before sending. A later rollback cannot retract a disclosure.

Run `python -m tn.review --json --sink show_total src/` on the application. Trace each finding to its rule, the action implementation and a test that observes the destination. A clean scan cannot establish authorization.
