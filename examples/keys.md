# Example setup and keys

Run the commands from the repository root after [installing TN](../docs/install.md#python-packages). The [addition example](add.py) needs only the core package. For the table examples, install the [adapters](../docs/install.md#adapter-installation) that connect TN to Polars, DuckDB and PostgreSQL.

```sh
python examples/add.py
```

## Signing and reading messages

Each application signs messages with its own key and verifies signatures with the other application’s public key.

To control access to individual fields, the application puts them in groups. Each group has keys for reading and publishing its fields.

The [table examples](editions.py) put rows in the `input` group and replies in `result`. The application supplying the table publishes `input` and reads `result`. The query application reads `input` and publishes `result`. Both read the policy revision in `policy_revision` and the signed table description in `dataset_edition`.

TN stores the encrypted policy in a separate group, `tn.agents`. The [local key provider](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-proto/crypto/tn-core/src/providers/keys.rs#L185-L210) adds `tn.agents` to the read list automatically. To publish a policy, include `tn.agents` in the `publish` list.

```python
from contextlib import contextmanager
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, Providers

@contextmanager
def sessions(app):
    metadata = ["policy_revision", "dataset_edition"]
    inputs = ["input", *metadata]
    keys = LocalKeys([*inputs, "result"])
    trust = PolicyDirectory()

    def connect(read, publish):
        identity = LocalIdentity(app)
        actor = identity.resolve(app)
        trust.trust(actor)
        keys.assign(actor, read=read, publish=[*publish, "tn.agents"])
        return Providers(identity, keys, trust).session(app, workflows=[])

    with connect(["result", *metadata], inputs) as publisher, connect(inputs, ["result"]) as reader:
        yield publisher, reader
```

The keys last for one run. Use [persistent keys](../docs/keys.md) to reopen messages after a restart.

## Policy selection

A signed **edition** links a table to a specific policy revision. A local query uses the edition the application selected. A catalog query asks Unity Catalog which edition is active. The application supplies the identity it trusts to sign the edition. TN verifies the signature before opening the table.

By default the examples run against a local HTTP server that simulates Unity Catalog. To run them against a disposable Unity Catalog server, set its loopback address before running the commands. Each run creates a new catalog.

```powershell
$env:TN_EXAMPLE_UNITY_URL = "http://127.0.0.1:8080"
```

```sh
export TN_EXAMPLE_UNITY_URL="http://127.0.0.1:8080"
```

For an [existing catalog](../tn-catalog/README.md#connection-settings), configure its URL, namespace, directory of signed files and trusted signing identity. The application supplies a function to load the encrypted bytes by message identifier. The PostgreSQL adapter supplies this function for stored messages.
