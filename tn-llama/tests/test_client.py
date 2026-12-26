"""Check the installed client against the server's governed request fixture."""

import json
from pathlib import Path

import pytest
import tn
from tn_llama_client.protocol import NativeModelRelease, build_model_request, model_request_digest

FIXTURES = Path(__file__).resolve().parents[1] / "crates/tn-runtime/tests/fixtures/governed"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_bytes())


def request():
    wire = MANIFEST["publications"]["calculation"]["wire"]
    source = tn.GovernedObject.parse(wire)
    use = tn.UseContext(**MANIFEST["uses"]["model"])
    return build_model_request(source, "Explain the result.", use, destination="internal-client")


def test_request_matches_runtime_digest():
    assert model_request_digest(request()) == (
        "sha256:b7e742ee84088d0f35ce36df746726ef00c67fc65c9569c5d38f0ef108b9518e"
    )


def test_digest_rejects_duplicate_destination():
    duplicate = b'{"destination":"untrusted",' + request()[1:]
    with pytest.raises(ValueError):
        model_request_digest(duplicate)


def test_release_preserves_wire_and_checks_identity():
    source = MANIFEST["publications"]["calculation"]
    output = MANIFEST["publications"]["joined"]
    value = dict(protocol="tn.llama.release.v2", run_id="test", trace=[],
                 source_object_id=source["object_id"], output_object_id=output["object_id"],
                 output_object=output["wire"])
    release = NativeModelRelease.from_http_json(json.dumps(value).encode())
    assert release.output_object.wire == output["wire"]
    value["output_object_id"] = source["object_id"]
    with pytest.raises(ValueError):
        NativeModelRelease.from_http_json(json.dumps(value).encode())


def test_package_exports_the_existing_client_and_request_types():
    import tn_llama_client as client
    from tn_llama_client.clients import GovernedLlamaClient, NativeOutputReader
    from tn_llama_client.transcript import HttpTranscript

    assert client.GovernedLlamaClient is GovernedLlamaClient
    assert client.NativeOutputReader is NativeOutputReader
    assert client.HttpTranscript is HttpTranscript
    assert client.NativeModelRelease is NativeModelRelease
    assert client.build_model_request is build_model_request
    assert client.model_request_digest is model_request_digest
