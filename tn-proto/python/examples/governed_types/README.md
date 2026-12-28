# A signed balance statement

The reviewer knows the ledger total and needs the line `BALANCE $39.00`. The heading, the fund balance and the pension balance arrive as separate signed inputs. Each has its own policy.

```python
def statement(label, fund, pension):
    total = fund.value + pension.value
    dollars, cents = divmod(total, 100)
    return {"line": f"{label.value.upper()} ${dollars}.{cents:02d}"}


reply = work.release(statement, label, fund, pension)
```

A received `tn.DataObject` gives Python access to the permitted fields. Adding two `tn.GovernedNumber` values carries the policies of the fund and pension. Converting the heading to uppercase reads a `tn.GovernedString`. Passing the function to `release` lets TN track these reads while Python formats a string.

The [local workflow](_accounts.py) checks the destination, the signed sources, the policy references and the complete line against the ledger. The signed `tn.GovernedObject` carries the three sources and their policies. The reviewer opens it and checks the line again before display. The displayed string is ordinary text. Send `bytes(reply)` to continue governed processing.

Run the example and its checks with the release Python environment.

```powershell
python statement.py
python check_statement.py
```

Replace the heading expression with the literal `BALANCE` and omit the heading input. The line looks identical. The workflow refuses the output because its source list lacks the signed heading. [Follow the calculation](walkthrough.html) to see which policies each step contributes.
