# Signing identities and group keys

Opening a [signed greeting](protocol.md#signed-messages) after restarting Python requires the original group keys. Replying as the same application also requires its signing key. A signature identifies the writer. A group's keys determine who can open its fields and who can publish to that group. The receiving application decides whether the verified writer and contract are appropriate for the requested use.

## Local keys

`tn.Session(rules)` creates temporary keys for local work. To keep one application's identity and groups across runs, use `tn.providers.FileKeyStore`. The following example uses the installed Python package and the [persistent key examples](../tn-proto/python/examples/persistent_keys/) in the source tree or platform archive. Run the commands from its root with the Python environment active.

The setup script creates `tn-hello` in your home directory and refuses to reuse an existing directory. The [store file](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-proto/crypto/tn-core/src/providers/file.rs) contains **unencrypted secret key material**. Use a private parent directory with access limited to your account. Keep it out of source control, shared folders and logs.

```sh
python tn-proto/python/examples/persistent_keys/setup.py "$HOME/tn-hello" --cipher btn
python tn-proto/python/examples/persistent_keys/hello_btn.py "$HOME/tn-hello" publish
python tn-proto/python/examples/persistent_keys/hello_btn.py "$HOME/tn-hello" read
```

The last process prints `Hello, world!`. The publisher wrote a signed `hello.tn`. The reader reopened the same identity and group keys, loaded the expected policy and admitted the publication for the greeting workflow.

| File | What the application does with it |
| --- | --- |
| `config.json` | Checks the application, cipher and group names against the store. |
| `keys/keystore.json` | Restores the signing identity and capabilities to read and publish both `messages` and `tn.agents`. |
| `agents.md` | Supplies the locally approved greeting policy. Protect it against unauthorized changes. |
| `hello.tn` | Carries the signed, encrypted publication. Transfer this file to a provisioned peer. Keep the keystore private. |

The following check prints the cipher and group names without exposing secret bytes.

```python
from pathlib import Path
from tn.providers import FileKeyStore

path = Path.home() / "tn-hello" / "keys" / "keystore.json"
store = FileKeyStore.open(path)
identity = store.resolve("hello-service")
grants = store.resolve(identity)
print(store.cipher, sorted(grants.groups))
```

Expected output is `btn ['messages', 'tn.agents']`. [Configuration](../tn-proto/python/examples/persistent_keys/configuration.py) passes the store to `Providers` for both identity and key resolution. `FileKeyStore.create` refuses to overwrite existing material. `open` fails if the store is missing or invalid. Creating a new store with the same application name generates different keys and cannot recover access to the earlier file.

For a separate installation using JWE or HIBE, choose a fresh directory, set `--cipher jwe` or `--cipher hibe`, and run the matching `hello_jwe.py` or `hello_hibe.py` for both operations. The [application code](../tn-proto/python/examples/persistent_keys/workflow.py) is the same.

## File handoff between processes

A publisher can finish before a worker starts. Both processes of the same application reopen the private [BTN installation](#local-keys). Only the signed file goes into the inbox. For services with different signing identities, see [separate peers](#separate-peers).

Save this script as `handoff.py` beside [configuration.py](../tn-proto/python/examples/persistent_keys/configuration.py). Choose an unused inbox path. [The publisher](../tn-proto/python/examples/persistent_keys/workflow.py) calls `result.write` to save the bytes of the signed greeting. The worker passes those bytes and its requested purpose to the configured session.

```python
from pathlib import Path
import sys

from configuration import configure
from workflow import publish

inbox = Path.home() / "tn-inbox"
session, policy = configure(Path.home() / "tn-hello", "btn")
with session:
    if sys.argv[1] == "send":
        inbox.mkdir()
        publish(inbox, session, policy)
    else:
        wire = (inbox / "hello.tn").read_bytes()
        message = session.receive(wire, purpose=sys.argv[1])
        print(message.get("message"))
```

From the repository or archive root, run each command in a fresh process.

```sh
python tn-proto/python/examples/persistent_keys/handoff.py send
python tn-proto/python/examples/persistent_keys/handoff.py greeting
python tn-proto/python/examples/persistent_keys/handoff.py research
```

The first command prints `Published hello.tn`. The second prints `Hello, world!` after checking the trusted writer and contract for `UseContext("hello-service", "greeting", "read")`. The third raises `ValueError` because the application has no receiving route for `research`. The file and keys are unchanged.

## Separate peers

Two services should have distinct signing identities even when they read the same group. In this example Alice supplies the greeting policy. Either peer can sign a greeting under it. Both use the same in-memory `LocalKeys` provider so that each has the matching group material. A fresh provider with identical group names would create unrelated keys.

Run the following script from the repository root. The [greeting policy](../tn-proto/python/examples/persistent_keys/agents.md) supplies the rules for `hello.message`. The policy directory pairs that contract with a specific use. Each peer requires the other peer's writer identity in addition to the directory's checks.

```python
from pathlib import Path

import tn
from tn.providers import LocalIdentity, LocalKeys, PolicyDirectory, PolicyRequest, Providers

text = Path("tn-proto/python/examples/persistent_keys/agents.md").read_text(encoding="utf-8")
app = "hello-service"
first, second = LocalIdentity(app), LocalIdentity(app)
alice, bob = first.resolve(app), second.resolve(app)
keys = LocalKeys(["messages"])
directory = PolicyDirectory()

for actor in (alice, bob):
    directory.trust(actor)
    keys.assign(actor, read=["messages"], publish=["messages", "tn.agents"])

policy = tn.Governance.from_markdown(alice.did, text, "agents.md", "hello.message")
use = tn.UseContext(app, "greeting", "read")
directory.add_policy(PolicyRequest("hello.message", use), policy)


def connect(identity, peer):
    session = Providers(identity, keys, directory).session(app, workflows=[])
    session.configure_receive(
        use=use, object_type="hello.message", groups=["messages"],
        decide=lambda ctx: ctx.writer == peer.did and directory.accept(ctx),
    )
    return session


with connect(first, bob) as a, connect(second, alice) as b:
    for sender, receiver in [(a, b), (b, a)]:
        source = sender.create({"message": "Hello, world!"}, policy, group="messages")
        message = receiver.receive(source.forward(), purpose="greeting")
        print(message.get("message"))
```

The script prints `Hello, world!` twice. The writer changes on the second message while Alice remains the governing authority. The two greetings originate independently. For a reply calculated from received data, use [a workflow release](protocol.md#signed-replies) to retain its sources.

`LocalKeys.assign` automatically adds read access to `tn.agents`. Publishing a message also requires explicit permission to publish its governance. Insert `keys.assign(bob, read=["messages"], publish=[])` immediately before the `with` statement. Bob can still read Alice's message. His attempt to publish the return message raises `tn.NotAPublisher`. Changing an assignment revokes sessions using the previous grants. Open a new session for the replacement grants.

## Key providers

Across processes, provision each service with its own signing identity and the group material assigned to it. A [provider](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-proto/python/tn/providers/__init__.pyi) connects those deployment settings to a session. The [provider example](../tn-proto/python/examples/providers/hello.py) separates the following responsibilities.

| Provider | Responsibility |
| --- | --- |
| Identity | Resolve an application name to its signing identity. The public identifier `identity.did` identifies the signer to peers. |
| Keys | Return a `KeySet` for that identity with the assigned `GroupCapability` objects, including `tn.agents`. Distinguish reading from publishing. |
| Governance | Supply contracts and workflows for approved uses. Check trusted writers, contract sets and release conditions. |
| Catalog | When configured, resolve a requested dataset edition and verify its signed metadata. Grant read access to the `policy_revision` and `dataset_edition` groups to the service that opens them. |

A catalog lookup supplies signed policies and edition records. The service still needs its own keys to open the selected groups. See [Unity Catalog configuration](../tn-catalog/README.md) for the trusted publisher and storage settings.
