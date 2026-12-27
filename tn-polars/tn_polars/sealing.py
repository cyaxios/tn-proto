"""Signed TN artifacts with a BTN key store for each release directory."""

from base64 import b64decode, b64encode
from pathlib import Path

from .release import PolicyDenied

CIPHER_NAME = "tn-btn"
_APPLICATION = "tn-polars"
_ARTIFACT = "polars.artifact"
_POLICY = """## polars.artifact
### instruction
Open the artifact only for the policy and audience in its release manifest.
### use_for
Release marker (UTF-8, base64): {marker}
### do_not_use_for
Any other policy or audience.
### consequences
Keep the artifact with its governance manifest.
### on_violation_or_error
Withhold the artifact.
"""


def governance_marker(policy_ref, audience):
    return f"{policy_ref}#audience={audience}"


class SealedBox:
    """Sign and encrypt artifacts under a persistent TN publishing identity."""

    def __init__(self, store):
        from tn.providers import PolicyDirectory, Providers

        if (store.application != _APPLICATION or store.cipher != "btn"
                or set(store.groups) != {"artifact", "tn.agents"}):
            raise ValueError("expected a TN-Polars BTN artifact keystore")
        self._providers = Providers(store, store, PolicyDirectory())

    @classmethod
    def open_dir(cls, key_dir):
        from tn.providers import FileKeyStore

        directory = Path(key_dir)
        path = directory / "keystore.json"
        if path.exists():
            return cls(FileKeyStore.open(path))
        if (directory / "producer.btn").exists():
            raise ValueError("existing producer.btn requires an explicit artifact migration")
        return cls(FileKeyStore.create(path, _APPLICATION, ["artifact"], cipher="btn"))

    @staticmethod
    def _policy(writer, marker):
        from tn import Governance

        # Preserve exact bytes across Markdown parsing, including whitespace.
        encoded = b64encode(marker.encode("utf-8")).decode("ascii")
        return Governance.from_markdown(
            writer, _POLICY.format(marker=encoded), "artifact.md", _ARTIFACT,
        )

    def seal(self, data, marker):
        with self._providers.session(_APPLICATION, workflows=[]) as session:
            policy = self._policy(session.did, marker)
            fields = {"payload": b64encode(data).decode("ascii")}
            return session.create(fields, policy, group="artifact").forward()

    def open(self, data, marker):
        from tn import GovernedError, UseContext

        try:
            with self._providers.session(_APPLICATION, workflows=[]) as session:
                expected = self._policy(session.did, marker)

                def accept(ctx):
                    return (
                        ctx.writer == session.did and ctx.object_type == _ARTIFACT
                        and ctx.governance.matches_contract(expected)
                        and set(ctx.object.group_names) == {"artifact", "tn.agents"}
                    )

                opened = session.receive(
                    data, use=UseContext(_APPLICATION, "handoff", "open"),
                    groups=["artifact"], decide=accept,
                )
                return b64decode(opened.get("payload"), validate=True)
        except (GovernedError, ValueError, TypeError, KeyError) as error:
            raise PolicyDenied(
                "sealed artifact refused to open: invalid signature, marker or entitlement"
            ) from error
