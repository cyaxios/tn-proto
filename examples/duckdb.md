# DuckDB group totals and minimum row counts

The query sums the values in each series. Series A contains `2` and `3`. Series B contains only `4`. The policy requires at least two rows in a series before its total can appear in a public result. Only A qualifies. Its values add up to `5`.

```python
def grouped_sum(con):
    return con.sql("""
        SELECT series, sum(value) AS total
        FROM samples GROUP BY series ORDER BY total DESC
    """)
```

## Results before and after a policy change

Run the [query example](duckdb_groups.py) after [installing the adapters](../docs/install.md#adapter-installation). It opens a local connection and a catalog connection. Both initially return the same total. The adapter formats the total as a decimal string, so it appears as `'5'`.

```sh
python examples/duckdb_groups.py
```

```text
Local minimum 2 [('A', '5')]
Unity minimum 2 [('A', '5')]
Unity minimum 3 []
Local minimum 2 [('A', '5')]
```

The application that published the table raises the minimum to three while both connections stay open. Neither series qualifies, so the catalog query returns an empty list. The local connection keeps the original policy, so it still returns A.

## Keys and local policy

The [key setup](keys.md) gives the table publisher and the query application distinct signing keys. The query application reads the published table and signs a reply. The publisher checks the signature and compares the rows in the signed message with the rows DuckDB returned to the application.

```python
with sessions("duckdb") as pair:
    run(*pair)
```

The [table definition](groups.py) specifies the grouping column, the sum and the minimum row count. The publisher signs that policy and the table it covers. The local connection takes the signed table and its selected policy together.

## Unity Catalog

The [catalog connection](keys.md#policy-selection) looks up the active table and policy on each query. The adapter applies the minimum through a `HAVING` clause before DuckDB returns the rows. The application submits identical SQL each time.

```python
from tn_catalog import UnityCatalog
from tn_catalog.testing import example_server
from tn_duckdb import connect

from editions import Editions, sessions
from groups import checks, grouped_sum, reviewed, samples


def run(publisher, reader):
    editions = Editions(publisher)
    first = samples(editions, minimum=2)
    access = checks(publisher, reader)
    local = connect(reader, tables=[first], **access)
    print("Local minimum 2", reviewed(editions, reader, first, grouped_sum(local)))

    with example_server() as server:
        editions.publish(server, first)
        catalog = UnityCatalog(
            server.url, server.namespace, root=server.root,
            authority=publisher.did, source=server.sources.__getitem__,
        )
        online = connect(reader, catalog=catalog, purpose="summary", **access)
        print("Unity minimum 2", reviewed(editions, reader, first, grouped_sum(online)))

        second = samples(editions, minimum=3, version="v2")
        editions.publish(server, second)
        print("Unity minimum 3", reviewed(editions, reader, second, grouped_sum(online)))
        print("Local minimum 2", reviewed(editions, reader, first, grouped_sum(local)))
```
