"""OpenAI Python clients bound to one TN-Llama model and signed source."""

import os

import httpx
import openai

from ._openai_transport import AsyncTransport, Binding, SyncTransport
from ._replies import AsyncClient, Client
from .clients import NativeOutputReader


def _binding(
    base_url: str | None, api_key: str | None, model: str | None, reader: NativeOutputReader,
) -> Binding:
    if base_url is None:
        base_url = os.environ.get("TN_LLAMA_URL", "")
    if api_key is None:
        api_key = os.environ.get("TN_LLAMA_KEY", "")
    if model is None:
        model = os.environ.get("TN_LLAMA_MODEL", "tn-llama")
    url = httpx.URL(base_url)
    if (url.scheme not in {"http", "https"} or not url.host or url.userinfo or url.query
            or url.fragment or url.path.rstrip("/") not in {"", "/v1"}):
        raise ValueError("Set base_url or TN_LLAMA_URL to a server URL with an optional /v1 path.")
    if url.scheme == "http" and url.host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Use HTTPS for a remote TN-Llama server.")
    if not api_key.strip() or not model.strip():
        raise ValueError("Set api_key or TN_LLAMA_KEY and supply a nonempty model alias.")
    if not isinstance(reader, NativeOutputReader) or reader.release_use is None:
        raise ValueError("Configure the recipient reader with the expected model release_use.")
    return Binding(url.copy_with(path="/v1/tn/chat/completions"), api_key, model, reader)


def OpenAI(
    *, reader: NativeOutputReader, base_url: str | None = None, api_key: str | None = None,
    model: str | None = None, timeout: float | httpx.Timeout = 600.0,
) -> openai.OpenAI:
    """Bind an OpenAI client to the reader's source, model use and destination."""
    transport = SyncTransport(_binding(base_url, api_key, model, reader))
    return Client(
        base_url="https://tn.invalid/v1", api_key="local", timeout=timeout, max_retries=0,
        http_client=httpx.Client(transport=transport, trust_env=False, follow_redirects=False),
    )


def AsyncOpenAI(
    *, reader: NativeOutputReader, base_url: str | None = None, api_key: str | None = None,
    model: str | None = None, timeout: float | httpx.Timeout = 600.0,
) -> openai.AsyncOpenAI:
    """Bind an asynchronous OpenAI client to the same TN admission path."""
    transport = AsyncTransport(_binding(base_url, api_key, model, reader))
    return AsyncClient(
        base_url="https://tn.invalid/v1", api_key="local", timeout=timeout, max_retries=0,
        http_client=httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False),
    )
