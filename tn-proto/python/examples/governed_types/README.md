# Governed objects, text and numbers

A fund contributes $24.00 and a pension contributes $15.00. An analyst adds the amounts. A reviewer needs a line that reads `BALANCE $39.00`. Turning the total into text changes its presentation. The fund and pension policies still matter because the line discloses their combined amount.

## Signed messages and working values

The [portfolio example](../portfolio_arithmetic.py) uses the `tn-proto` SDK. It represents the same amounts in cents. A configured workflow verifies the signed messages, opens the permitted fields and publishes the total.

```python
left = work.receive(first)
right = work.receive(second)
total = left.value + right.value
reply = work.release({"total_cents": total})
```

| Python type | What the program holds |
| --- | --- |
| `tn.GovernedObject` | A signed publication, such as `reply`. Its protected groups are encrypted. Send it as `bytes(reply)`. |
| `tn.DataObject` | The working record returned by `receive`. Its `snapshot` identifies the signed version. |
| `tn.GovernedString` | Text tied to signed records. Operations such as `heading.label.strip().upper()` preserve the heading policy. |
| `tn.GovernedNumber` | An arithmetic expression tied to the input records and their revisions. `total.sources` and `total.policies` identify what contributed. |

Addition creates a working result. The workflow checks the proposed output and signs it at release. If an input changes between addition and release, TN requires recalculation. Reading `left.get("value")` returns a plain Python number. Arithmetic on that number outside a tracked calculation loses the connection to the record.

The [balance range example](../balance_range.py) formats a dollar amount using the SDK alone. It runs the calculation inside `work.release` so the text in the signed result retains the policies on the tested accounts.

## Governed fields in a statement

The [tn-governed value runtime](https://github.com/gsaluncf/tn-governed/tree/review/tn-values-20261227) checks individual operations. Its `TNString` and `TNNumeric` objects each refer to a field in a signed publication. A reference identifies the publication, group and field. In [the statement example](statement.py), `label` refers to the heading and the two amounts use Python `Decimal` values in dollars.

```python
from tn_governed.values import TNString, TNNumeric

with context:
    total = fund + pension
    heading = label.upper()
    amount = total.as_string()
    report = heading + " $" + amount

text = report.reveal(context, destination="internal-review")
```

| Expression | Result | Policies on the result |
| --- | --- | --- |
| `fund + pension` | `TNNumeric` | Fund and pension |
| `label.upper()` | `TNString` | Heading |
| `total.as_string()` | `TNString` | Fund and pension |
| `heading + " $" + amount` | `TNString` | Heading, fund and pension |
| `report.reveal(...)` | Python `str` containing `BALANCE $39.00` | The signed report retains its policies. The returned string carries none. |

Each supported calculation here publishes a governed result. `report.publication.object` is its `tn.GovernedObject`. Use `context.inspect(report).policies` to inspect the contracts. The decisions refer to the participating policies. The SDK arithmetic example also records direct source links on its reply.

Use `.as_string()` when text will enter another governed calculation. A `TNString` is a Python `str` subclass whose underlying characters identify the field. A library that reads those characters directly can receive a locator. Send the TN publication through the application’s transport when the next recipient needs a governed value. Python formatting and `str()` can request disclosure. Use `.reveal()` at the point where an authorized reader needs the characters.

## Policy actions

[The local issuer](_accounts.py) supplies the signed inputs. The example evaluator implements the [statement rules](statement.policy) and requires a signed monitoring record before each permitted operation. Removing the monitor stops addition. An external destination cannot receive the statement. The uppercase heading comes from the Python expression. Application code and the evaluator implement the policy requirements.

## Running the examples

Run `python portfolio_arithmetic.py` in the parent directory with the TN SDK installed. Run the following commands in this directory with the Python 3.12 environment from the separate `tn-governed` project and its matching dependencies.

```sh
python statement.py
python check_statement.py
```

The checks verify the signed publications, policy combinations, monitoring receipts and disclosure decisions. For a development checkout with the TN SDK installed, adding the sibling `tn-governed/src` directory to `PYTHONPATH` loads the value classes directly. The example needs no SQL driver or Polars installation. The example uses temporary local keys and sample policies. Policy discovery through Unity belongs to the [table adapters](../../../../tn-catalog/README.md).

Download the [interactive example](walkthrough.html) and open it in a browser to explore the saved results offline.
