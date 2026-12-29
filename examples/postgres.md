# PostgreSQL storage permissions

A policy can allow a sum and restrict where the input table is stored. The input here is the [sample table](groups.py) with values `2` and `3` in series A and `4` in series B. The application packages the table as one encrypted message. To store it, the application must select the signed rule for the destination table.

```python
def store_local(db, publisher, editions, wire, selection):
    local = editions.catalog.select("samples", "v1", selection.edition_record_id, db.storage_use)
    return db.store(publisher, wire, local)
```

## Database and results

The [storage example](postgres_store.py) needs the [adapters](../docs/install.md#adapter-installation) and a disposable database on `127.0.0.1` or `::1`. Use a role that can create a schema. Set the database name, port and user for your installation. These commands assume a PostgreSQL password file.

**PowerShell**

```powershell
$env:TN_TEST_POSTGRES_DSN = "host=127.0.0.1 port=5432 dbname=tn_demo user=demouser"
```

**Bash**

```sh
export TN_TEST_POSTGRES_DSN="host=127.0.0.1 port=5432 dbname=tn_demo user=demouser"
```

**Stored rows and query result**

```sh
python examples/postgres_store.py
```

```text
Write refused with calculation permission, rows 0
Local storage permission, rows 1
Unity retry, rows 1
Public total [('A', '5')]
```

The final [DuckDB query](duckdb.md) reads the stored table and returns a signed total for A. Only A has enough rows for publication.

## Keys and local policy

PostgreSQL authenticates the database user. The [TN keys](keys.md) identify the application that signed the message. The name `duckdb` identifies the application that will query the stored table.

```python
with test_database(os.environ["TN_TEST_POSTGRES_DSN"]) as (db, count):
    with sessions("duckdb") as pair:
        run(db, count, *pair)
```

The publisher signs a rule that names the target database, schema and table. The first request specifies calculation as its use. For the second request, `store_local` specifies storage at the signed destination as its use. The adapter checks that destination before insertion.

```python
editions = Editions(publisher)
wire, compute = samples(editions, storage=[db.storage_use])
```

## Unity Catalog

The retry uses [Unity Catalog](keys.md#policy-selection) to check whether the storage rule still applies. The adapter reads the encrypted message by its identifier and checks that the catalog still points to the same table version before retrying the write.

```python
def retry(db, publisher, server):
    registry = db.catalog(server.url, server.namespace, root=server.root, authority=publisher.did)
    snapshot = registry.resolve(publisher, ["samples"], db.storage_use)
    active = snapshot.tables["samples"]
    snapshot.confirm()
    return db.store(publisher, active.wire, active.selection)
```

Both successful writes return the same identifier. The script checks that PostgreSQL holds one row, then removes the temporary schema.
