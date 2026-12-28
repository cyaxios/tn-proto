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

## A rule for a local review screen

Suppose the policy owner approves displaying the reconciled total on a local review screen. Bind that name to the actual screen in trusted configuration. A caller must never be able to substitute a different destination.

For the exercise, work in a disposable copy of `tn-proto/python/examples/` or the installer's `example/` directory. Use Python 3.12 with TN installed and OPA 1.x on `PATH`. Add the helper functions to `eligible_balances.py` above `exchange`.

Identify each approved contract by its authority, full reference and revision. The account policies share a content hash but have distinct references.

```python
import json


def contract_ids(policies):
    return sorted(
        [[p.governed_by, p.policy_ref, p.revision_id] for p in policies],
        key=json.dumps,
    )
```

Configure `reviewed.json` from independently approved contracts. Keep it and the Rego rules under administrative control, outside the request handler. Never build the approved list from the incoming message.

The exercise creates temporary identities. To prepare test data for each reviewer, put this setup block just after `expected` is defined inside `exchange`. It uses the contracts the reviewer issued before receiving the report.

```python
from pathlib import Path

reviewed = {"reviewed": contract_ids(expected.values())}
Path("reviewed.json").write_text(json.dumps(reviewed), encoding="utf-8")
```

Save `review.rego` beside `reviewed.json`. An added, missing or changed contract requires a fresh review.

```rego
package tn.review

import rego.v1

default decision := {"allow": false, "actions": []}

decision := {"allow": true, "actions": ["reconcile"]} if {
    count(input.contracts) > 0
    input.contracts == data.reviewed
    input.object_type == "account.eligible_total"
    input.application == "accounts"
    input.purpose == "review"
    input.operation == "display"
    input.destination == "local-review-screen"
    input.fields == {"value": "total_cents"}
}
```

## Enforcing the decision

Run the adapter from the trusted rules directory. It sends OPA the policy identities and field mapping without the balance. A successful OPA process can return a denial, so inspect the decision before calling the screen.

```python
import subprocess


def evaluate(request):
    result = subprocess.run(
        ["opa", "eval", "--stdin-input", "--strict-builtin-errors", "--fail",
         "--format=values", "--data", "review.rego", "--data", "reviewed.json",
         "data.tn.review.decision"],
        input=json.dumps(request).encode(), capture_output=True, check=True, timeout=5,
    )
    decisions = json.loads(result.stdout)
    if type(decisions) is not list or len(decisions) != 1:
        raise ValueError("Expected one OPA decision")
    return decisions[0]
```

Pass the verified report, the independent ledger amount and the application's local display function to `display_total`. The adapter knows how to reconcile. It stops if OPA requires an action it cannot perform.

```python
import tn


def display_total(report: tn.DataObject, ledger_cents, show_total):
    if report.has_unreleased_changes:
        raise tn.UseDenied("Expected the signed total")
    decision = evaluate({
        "contracts": contract_ids(report.policies),
        "object_type": report.object_type,
        "application": "accounts",
        "purpose": "review",
        "operation": "display",
        "destination": "local-review-screen",
        "fields": {"value": "total_cents"},
    })
    if type(decision) is not dict or decision.get("allow") is not True:
        raise tn.UseDenied("No grant for this display")
    if set(decision) != {"allow", "actions"} or decision["actions"] != ["reconcile"]:
        raise tn.UseDenied("Unexpected display requirements")
    total = report.get("value")
    if type(total) is not int or type(ledger_cents) is not int or total != ledger_cents:
        raise tn.UseDenied("Reconciliation failed")
    show_total(total_cents=total)
```

The application calls `display_total(result, ledger_cents, show_total)` with its configured screen. Let errors stop the display. Printing the total on failure would disclose it through a different destination.

## Verifying enforcement

In `exchange`, replace the final comparison and print with this test. It records what the screen receives for a correct ledger and a ledger that differs by one cent.

```python
calls = []
display_total(result, ledger_cents, lambda **fields: calls.append(fields))
assert calls == [{"total_cents": 2400}]

calls.clear()
try:
    display_total(result, ledger_cents + 1, lambda **fields: calls.append(fields))
except tn.UseDenied:
    assert calls == []
else:
    raise AssertionError("Expected the discrepancy to stop the display")
```

Run `python eligible_balances.py` from the copy. Both reviewers should finish without output. For additional refusal tests, keep the approved data fixed and vary the excluded account's policy or the destination. Repeat with OPA unavailable. Check that the screen receives no calls.

For database writes, verify required effects inside the transaction and roll back on failure. For an email, prompt or HTTP request, complete all prerequisites before sending. A later rollback cannot retract a disclosure.

Run `python -m tn.review --json --sink show_total src/` on the application. Trace each finding to its rule, the action implementation and a test that observes the destination. A clean scan cannot establish authorization.
