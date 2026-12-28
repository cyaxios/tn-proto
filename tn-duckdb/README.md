# DuckDB reports on signed tables

The [DuckDB Quickstart](https://duckdb.org/docs/current/quickstart) groups sales by product. Two notebook sales add up to 15.00. One pencil sale comes to 4.50. Once the CSV has been loaded into a table named `sales`, the same Python function works with a DuckDB connection or a TN connection.

```python
def revenue(con):
    return con.sql("""
        SELECT product, sum(quantity * price) AS revenue
        FROM sales
        GROUP BY product
        ORDER BY revenue DESC
    """)
```

## Public and internal results

Suppose the publisher requires at least two contributing sales in a public subtotal. The analyst still asks for revenue by product. TN applies the audience rule before returning rows.

| Product | Plain DuckDB | Internal report | Public report |
| --- | ---: | ---: | ---: |
| Notebook | 15.00 | 15.00 | 15.00 |
| Pencil | 4.50 | 4.50 | Omitted |

The example publisher added this rule to the Quickstart data. DuckDB counts sale rows with a non-null amount. Equal amounts count separately. A null product or account key invalidates the table.

The public query adds `HAVING count(quantity * price) >= 2`. Both reports sort tied totals by product. The signed rule also supplies a source credit and tells the adapter to return fixed-scale decimal strings with half-even rounding. The internal report carries both products. The public report contains no pencil row.

For a join, TN evaluates the signed rule on each table, including tables used only to select rows. The shared Rust evaluator returns the required key checks, group minimum, rounding scale and credit. The adapter checks these parameters against the signed terms before giving DuckDB any rows. A single public report must satisfy the largest minimum across its inputs.

## Application code

[duckdb_queries.py](examples/duckdb_queries.py) contains the SQL. The application [configures Unity Catalog](../tn-catalog/README.md) once and supplies its admission and publication decisions.

```python
from tn_duckdb import connect

con = connect(session, catalog=catalog, purpose="quickstart", audience="public",
              accept=admit, release=publish)
result = revenue(con)
rows = result.fetchall()       # [("Notebook", "15.00")]
wire = bytes(result)
```

The driver identifies the tables in the SQL, resolves their current policies in Unity, verifies the signed editions and opens the matching data. It checks the assignments again before signing the result. Each call uses a fresh in-memory DuckDB database.

In [the example](examples/quickstart.py), the publisher changes the public minimum from two sales to three. The next call to `revenue(con)` on the same connection returns an empty list. The signed report includes the revised source credit.

The signed report carries the source references, policy revisions and dataset bindings. The encrypted result group contains the rows, source credits, canonical requested SQL, executed SQL, rounding and audience rules. The example publisher checks the returned editions and independently calculates the permitted sales totals from its own CSV.

## Eligibility across tables

The [Polars guide](../tn-proto/python/examples/polars_guide/README.md) shows why a field that selects rows can govern a result even after that field disappears. The same question comes up when one signed table holds balances and another holds eligibility.

```sql
SELECT coalesce(sum(balance), 0) AS total_cents
FROM balances JOIN eligibility USING (account)
WHERE eligible
```

Account A contributes 2,400 cents. B has 1,500 cents and is ineligible. Both account keys and the eligibility flag determine which balances count. Both policies travel with the total even when every flag is false. The lookup requires a unique, non-null account key on each side. Missing or null flags contribute no balance.

## Supported queries

This adapter accepts the aggregate specified by the signed `Metric`. It supports a sum of one numeric column or a product of two, optional grouping and an optional eligibility join. DuckDB parses the submitted SQL. The adapter compares its syntax tree with the declared metric and executes the SQL it generates for the audience. Other queries, files and arbitrary connection methods are outside this interface.

## Local execution

Activate the [release environment](../docs/install.md) and run `python tn-duckdb/examples/quickstart.py` from its root directory.

For development in a source checkout with the matching TN-Proto wheel installed, run these commands from `tn-duckdb`.

```sh
python -m pip install ../tn-catalog ".[test]"
python examples/quickstart.py
python -m pytest -q
```

The example uses a temporary HTTP catalog and separate signing identities. [Example server settings](../tn-catalog/README.md#example-server) select a disposable Unity instance. DuckDB 1.5.4 is pinned because this adapter uses its SQL syntax tree representation.

Download the [interactive example](walkthrough.html) and open it in a browser to explore the saved results offline.
