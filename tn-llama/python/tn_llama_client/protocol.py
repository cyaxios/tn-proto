"""Closed wire-format helpers for governed tn-llama requests."""

import hashlib
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import tn


def _without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, member in pairs:
        if key in value:
            raise ValueError("release response must not contain duplicate JSON keys")
        value[key] = member
    return value


def build_model_request(
    object: "tn.GovernedObject", prompt: str, use: "tn.UseContext", *, destination: str,
) -> bytes:
    """Transport an exact native publication and complete use to the v2 endpoint."""
    return _encode_request(_request_payload(object, prompt, use, destination=destination))


def _encode_request(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _request_payload(
    object: "tn.GovernedObject", prompt: str, use: "tn.UseContext", *, destination: str,
) -> dict:
    import tn
    if not isinstance(object, tn.GovernedObject) or not isinstance(use, tn.UseContext):
        raise TypeError("model requests require a native GovernedObject and UseContext")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("model prompt must be a nonempty string")
    if (not isinstance(destination, str) or not destination.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in destination)):
        raise ValueError("model destination must be a nonempty string without controls")
    return {
        "protocol": "tn.llama.request.v2", "tn_object": object.wire,
        "use": {"application": use.application, "purpose": use.purpose, "operation": use.operation},
        "destination": destination,
        "messages": [{"role": "user", "content": prompt}], "stream": False,
    }


def model_request_digest(body: bytes) -> str:
    """Bind a submitted v2 request using the native protocol's canonical digest."""
    import tn

    value = json.loads(body, object_pairs_hook=_without_duplicate_keys)
    required = {"protocol", "tn_object", "use", "destination", "messages", "stream"}
    if (not isinstance(value, dict) or set(value) != required
            or value["protocol"] != "tn.llama.request.v2" or value["stream"] is not False
            or not isinstance(value["use"], dict)
            or not isinstance(value["messages"], list) or len(value["messages"]) != 1
            or not isinstance(value["messages"][0], dict)
            or set(value["messages"][0]) != {"role", "content"}
            or value["messages"][0]["role"] != "user"):
        raise ValueError("request digest requires the exact native v2 request shape")
    source = tn.GovernedObject.parse(value["tn_object"])
    use = tn.UseContext(**value["use"])
    _request_payload(source, value["messages"][0]["content"], use, destination=value["destination"])
    return _payload_digest(source.id, value)


def _payload_digest(source_id: str, value: dict) -> str:
    bound = {"object_id": source_id, "use": value["use"],
             "destination": value["destination"], "messages": value["messages"]}
    encoded = json.dumps(bound, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(b"tn.llama.request.v2\0" + encoded.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class NativeModelRelease:
    """Closed v2 transport; its native object remains encrypted until admission."""

    run_id: str
    source_object_id: str
    output_object_id: str
    output_object: "tn.GovernedObject"
    trace: list[Any]
    tool_objects: tuple["tn.GovernedObject", ...] = ()

    @classmethod
    def from_http_json(cls, raw: bytes) -> "NativeModelRelease":
        import tn
        value = json.loads(raw, object_pairs_hook=_without_duplicate_keys)
        required = {
            "protocol", "run_id", "source_object_id", "output_object_id",
            "output_object", "trace",
        }
        allowed_shapes = (required, required | {"tool_objects"})
        if not isinstance(value, dict) or set(value) not in allowed_shapes:
            raise ValueError("native release response must have the exact v2 shape")
        if value["protocol"] != "tn.llama.release.v2":
            raise ValueError("native release response has an unsupported protocol")
        if (any(not isinstance(value[key], str) or not value[key] for key in required - {"trace"})
                or not isinstance(value["trace"], list)):
            raise ValueError("native release response fields have unexpected types")
        if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", value[key])
               for key in ["source_object_id", "output_object_id"]):
            raise ValueError("native release response needs canonical object identities")
        output = tn.GovernedObject.parse(value["output_object"])
        if output.id != value["output_object_id"]:
            raise ValueError("native output identity differs from its response wrapper")
        raw_tools = value.get("tool_objects", [])
        if not isinstance(raw_tools, list) or any(
            not isinstance(item, str) for item in raw_tools
        ):
            raise ValueError("native tool objects must be a list of exact wire strings")
        tools = tuple(tn.GovernedObject.parse(item) for item in raw_tools)
        tool_ids = [item.id for item in tools]
        if len(set(tool_ids)) != len(tool_ids):
            raise ValueError("native tool objects must have unique identities")
        return cls(
            value["run_id"], value["source_object_id"], output.id, output,
            value["trace"], tools,
        )
