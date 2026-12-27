"""Translate OpenAI text requests into native TN-Llama exchanges."""

import json
import re
import time
from contextlib import aclosing, closing
from dataclasses import dataclass, field
from typing import Any

import httpx
from tn.governed import GovernedError, NotEntitled, UseDenied

from .clients import NativeOutputReader, _denial_code
from .protocol import (
    NativeModelRelease,
    _encode_request,
    _payload_digest,
    _request_payload,
    _without_duplicate_keys,
)

_ENDPOINTS = {
    "/v1/chat/completions": "messages",
    "/v1/responses": "input",
    "/v1/completions": "prompt",
}


class InvalidRequest(ValueError):
    """A request the signed TN-Llama protocol cannot represent."""


def _user_text(value: Any, field: str) -> str:
    if field == "prompt" or (field == "input" and isinstance(value, str)):
        text = value
    else:
        if not isinstance(value, list) or len(value) != 1:
            raise InvalidRequest("Provide a single user message.")
        message = value[0]
        if field == "input" and isinstance(message, dict) and message.get("type") == "message":
            message = {k: v for k, v in message.items() if k != "type"}
        if (not isinstance(message, dict) or set(message) != {"role", "content"}
                or message["role"] != "user"):
            raise InvalidRequest("TN-Llama requires one user message with text content.")
        text = message["content"]
        if isinstance(text, list) and len(text) == 1:
            part = text[0]
            kind = "text" if field == "messages" else "input_text"
            if isinstance(part, dict) and set(part) == {"type", "text"} and part["type"] == kind:
                text = part["text"]
    if not isinstance(text, str) or not text.strip() or "tn-ref:" in text:
        raise InvalidRequest("Provide a public text instruction. Bind governed fields through the reader.")
    return text


def _prompt(body: dict, field: str, model: str) -> str:
    if not isinstance(body, dict) or body.get("model") != model:
        raise InvalidRequest("Use the model alias configured for this TN-Llama server.")
    if body.get("stream", False) is not False:
        raise InvalidRequest("TN-Llama verifies a complete signed report before returning text.")
    allowed = {field, "model", "stream"}
    if field != "prompt" and body.get("store") is False:
        allowed.add("store")
    if field != "input" and type(body.get("n")) is int and body["n"] == 1:
        allowed.add("n")
    if body.keys() - allowed:
        raise InvalidRequest("The governed endpoint does not support these generation options.")
    return _user_text(body.get(field), field)


@dataclass(frozen=True)
class Binding:
    endpoint: httpx.URL
    api_key: str = field(repr=False)
    model: str
    reader: NativeOutputReader

    def prepare(self, request: httpx.Request) -> tuple[httpx.Request, str]:
        field = _ENDPOINTS.get(request.url.path)
        if (not field or request.method != "POST" or request.url.query
                or request.url != httpx.URL("https://tn.invalid" + request.url.path)):
            raise InvalidRequest("Unsupported TN-Llama endpoint.")
        try:
            body = json.loads(request.content, object_pairs_hook=_without_duplicate_keys)
        except ValueError:
            raise InvalidRequest("Expected a JSON request.") from None
        prompt = _prompt(body, field, self.model)
        source = self.reader.expected_source
        payload = _request_payload(
            source, prompt, self.reader.release_use,
            destination=self.reader.destination,
        )
        native = httpx.Request(
            "POST", self.endpoint, content=_encode_request(payload),
            extensions={"timeout": request.extensions["timeout"]},
            headers={"Authorization": "Bearer " + self.api_key, "Content-Type": "application/json"},
        )
        return native, _payload_digest(source.id, payload)

    def admit(self, path: str, digest: str, raw: bytes) -> httpx.Response:
        release = NativeModelRelease.from_http_json(raw)
        report = self.reader.open(release, expected_request_digest=digest if release.tool_objects else None)
        if report.get("request_digest") != digest:
            raise ValueError("Signed report does not match the submitted request.")
        text = report.get("report_html")
        if not isinstance(text, str):
            raise ValueError("Expected a signed text report.")
        content = _result(_ENDPOINTS[path], self.model, release, text)
        return httpx.Response(200, json=content, extensions={"tn": report})


def _result(field: str, model: str, release: NativeModelRelease, text: str) -> dict:
    now = int(time.time())
    result = {"id": release.output_object_id, "model": model, "tn_output_object_id": release.output_object_id,
              "tn_source_object_id": release.source_object_id}
    if field == "input":
        message = {
            "id": release.output_object_id, "type": "message", "role": "assistant",
            "status": "completed", "content": [{"type": "output_text", "text": text, "annotations": []}],
        }
        return dict(result, object="response", status="completed", created_at=now, output=[message],
                    parallel_tool_calls=False, tool_choice="none", tools=[], store=False)
    choice = {"index": 0, "finish_reason": "stop", "logprobs": None}
    if field == "messages":
        choice["message"] = {"role": "assistant", "content": text}
        return dict(result, object="chat.completion", created=now, choices=[choice])
    choice["text"] = text
    return dict(result, object="text_completion", created=now, choices=[choice])


def _error(status: int, message: str, code: str = "tn_invalid_request") -> httpx.Response:
    return httpx.Response(status, json={"error": {"message": message, "type": "tn_error", "code": code}})


def _finish(binding, path, digest, status, raw):
    if status != 200:
        code = _denial_code(raw)
        if not re.fullmatch(r"tn_[a-z0-9_]{1,96}", code):
            code = "tn_http_error"
        return _error(status if 400 <= status <= 599 else 502, "TN-Llama rejected the request.", code)
    try:
        return binding.admit(path, digest, raw)
    except (PermissionError, NotEntitled, UseDenied):
        return _error(403, "TN denied report admission.", "tn_admission_denied")
    except (GovernedError, ValueError, KeyError, TypeError, RuntimeError):
        return _error(502, "TN could not verify the signed report.", "tn_verification_failed")


class SyncTransport(httpx.BaseTransport):
    def __init__(self, binding: Binding):
        self.binding = binding
        self.http = httpx.HTTPTransport(trust_env=False)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        request.read()
        try:
            native, digest = self.binding.prepare(request)
        except InvalidRequest as exc:
            return _error(400, str(exc))
        with closing(self.http.handle_request(native)) as response:
            return _finish(self.binding, request.url.path, digest, response.status_code, response.read())

    def close(self) -> None:
        self.http.close()


class AsyncTransport(httpx.AsyncBaseTransport):
    def __init__(self, binding: Binding):
        self.binding = binding
        self.http = httpx.AsyncHTTPTransport(trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        try:
            native, digest = self.binding.prepare(request)
        except InvalidRequest as exc:
            return _error(400, str(exc))
        async with aclosing(await self.http.handle_async_request(native)) as response:
            return _finish(self.binding, request.url.path, digest, response.status_code, await response.aread())

    async def aclose(self) -> None:
        await self.http.aclose()
