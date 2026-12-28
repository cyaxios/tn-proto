# TN-Proto for Python

TN-Proto carries data and its conditions of use in a signed, encrypted message. The receiving application can check who published a value, which policy applies and which fields it may open for a specific task. A signed reply can carry the policies and source references of the inputs used to compute it.

## Install

```sh
python -m pip install "tn-proto==2026.12.31"
```

Use CPython 3.12 for the examples. The `tn` module loads the Rust implementation included in the platform wheel.

## Read a signed balance

A reviewer expects a balance in cents from a known writer. This example uses a temporary session for both roles so it can run in one process. The reader selects the expected writer and policy before receiving any bytes.

```python
import tn

rules = """## account.balance
### instruction
Read the balance in cents for an internal ledger check.
### use_for
Reconciliation.
### do_not_use_for
External reports.
### consequences
Compare the amount with the ledger before displaying a confirmation.
### on_violation_or_error
Withhold confirmation.
"""

with tn.Session(rules) as session:
    expected = session.policy("account.balance")
    writer = session.did

    def accept(context):
        return (
            context.use_context == tn.UseContext("ledger", "reconciliation", "read")
            and context.writer == writer
            and context.object_type == "account.balance"
            and len(context.policies) == 1
            and context.policies[0].matches_contract(expected)
        )

    balance = session.create({"cents": 2400}, expected, object_type="account.balance")
    wire = balance.forward()
    received = session.receive(
        wire, use=tn.UseContext("ledger", "reconciliation", "read"),
        groups=["default"], decide=accept,
    )
    ledger_cents = 2400
    if received.get("cents") != ledger_cents:
        raise ValueError("Balance differs from the ledger")
    print("Balance reconciled")
```

TN verifies the publication and calls `accept` to check the use, writer, type and contract before opening the requested group. The ledger comparison implements the policy's required action. Changing `ledger_cents` to `2401` withholds confirmation even when the message is authentic.

## Calculate and reply

The [two-peer example](https://github.com/cyaxios/tn-proto/blob/main/tn-proto/python/examples/portfolio_arithmetic.py) configures independent identities and a shared group. Adding `left.value + right.value` preserves both sources. The workflow signs the total for the reviewer. Reading a field with `get()` hands ordinary Python data to the application.

[Protocol and platform guide](https://github.com/cyaxios/tn-proto) · [Python examples](https://github.com/cyaxios/tn-proto/tree/main/tn-proto/python/examples)
