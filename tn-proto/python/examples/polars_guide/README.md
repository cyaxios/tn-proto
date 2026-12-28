# Polars queries on signed tables

The [Polars Getting Started guide](https://docs.pola.rs/user-guide/getting-started/) gives Alice, Ben, Chloe and Daniel a birthdate, weight in kilograms and height in metres. [queries.py](queries.py) uses the guide’s data and expressions for selection, filtering, grouping and a left join. Run it with Polars alone.

```sh
python queries.py
```

## Which rows contribute to a mean

The guide’s date filter keeps Ben, Chloe and Daniel. Pass that result to the same function that computes the mean for everyone.

```python
def born_before_1990(df):
    return df.filter(pl.col("birthdate").dt.year() < 1990)


def average_weight(df):
    return df.select(pl.col("weight").mean().round(2).alias("avg_weight"))


everyone = average_weight(people)
older = average_weight(born_before_1990(people))
```

Both results contain only `avg_weight`. Changing Alice’s birthdate to 1989 would include her weight in the second mean. That makes birthdate a source of the result even though the report omits it.

| People included | Mean | Value column | Selection column | Permitted audience |
| --- | ---: | --- | --- | --- |
| Everyone | 66.78 kg | weight | | Internal and public |
| Born before 1990 | 69.73 kg | weight | birthdate | Internal |

The example policy classifies weight as public and birthdate as confidential. A confidential column limits the report to internal use whether it supplies a value or selects the rows. Public aggregates also need at least two contributing rows. Both means meet the size rule. Only the second depends on a confidential field.

## Signed reports

[governed.py](governed.py) runs the same query functions on admitted TN-Polars frames. The application supplies the permitted operations, field classifications and reporting rules in [_catalog.py](_catalog.py). The queries implement the calculations, including rounding.

```python
data = tables()
with signed_tables(data) as guide:
    people = guide.tables["people"]
    report = average_weight(born_before_1990(people))
    message = guide.publish(report)
    received = guide.read(message)
    print(received.get("rows", group="result"))
```

The publisher signs a separate edition for each table. The Polars adapter looks up the active edition in Unity Catalog and verifies its OPA evaluator before opening the rows. Reloading the tables picks up a new signed policy. Each existing frame retains the edition it opened. TN-Polars tracks the input columns in each expression and the columns that select or group rows. The analyst signs and encrypts the report. The publisher checks the returned editions and opens the report. This example also runs the query in plain Polars and compares the rows. TN verifies the signed report. The Python comparison checks the calculation.

| Query | What to inspect in the signed result |
| --- | --- |
| `measurements` | BMI depends on weight and height. Birth year depends on birthdate. |
| `by_decade` | Birthdate assigns a person to a group. The first group contains Alice, the second contains three people. |
| `with_family` | Each table contributes its own name column to the match. Alice has three siblings even though she appears third in the family table. |

## Eligible balances

The same join and filter answer a different question when a separate table determines eligibility.

```python
def eligible_total(balances, eligibility):
    return (
        balances.join(eligibility, on="account", how="left")
        .filter(pl.col("eligible"))
        .select(pl.col("balance").sum().alias("total_cents"))
    )
```

A contributes 2,400 cents. B has 1,500 cents and is ineligible. The signed total references both tables. Its value comes from `balances.balance`. Row membership depends on both account columns and `eligibility.eligible`.

Change B’s flag to `True` in `tables()` and run the example again. The total becomes 3,900 cents. Set both flags to `False` and the total becomes zero. Both policies still accompany the result.

## Local execution

Run the guide with the Python 3.12 environment created by the release installer. It includes Polars, TN-Proto, [TN-Polars](../../../../tn-polars/README.md) and [TN-Catalog](../../../../tn-catalog/README.md). The publisher combines the bundled OPA module with each table’s policy data and registers the signed edition. The example starts an HTTP fixture by default. Set `TN_EXAMPLE_UNITY_URL` only for a disposable loopback Unity server. The tests also use pytest.

```sh
python governed.py
python -m pytest -q test_guide.py
```

TN-Polars tracks these operations on governed frames. Converting the inputs to ordinary Python rows before the query loses column tracking. TN signs each table as a unit. The report identifies the tables and columns that influenced the calculation without assigning a separate signature to each cell.

Download the [interactive example](walkthrough.html) and open it in a browser to explore the saved results offline.
