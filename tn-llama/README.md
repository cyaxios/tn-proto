# TN-Llama with the OpenAI Python SDK

A portfolio application has a signed total. The question goes in the message. The balance stays in the encrypted publication attached to the client. With the [client configured for this total](#client-setup), the application uses the OpenAI SDK.

```python
reply = client.chat.completions.create(
    model="portfolio",
    messages=[{"role": "user", "content": "Explain the total."}],
)
text = reply.choices[0].message.content
```

The same client accepts a Responses call. Both methods return text from a verified report.

```python
reply = client.responses.create(model="portfolio", input="Explain the total.")
text = reply.output_text
```

## CPU server

The API key authenticates the HTTP request. The signed portfolio total also needs a TN reader that can open the approved groups and a separate writer that can sign the report. Use the [platform archive](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31) and your deployment's approved GGUF model, private API key file and runtime configuration.

- In [`runtime.json`](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-llama/crates/tn-runtime/src/config.rs#L52), use version `tn.llama.runtime.v2`, the model's approved SHA-256 hex digest in `model_sha256`, and absolute paths for the separate input and output keys, audit file and trace directory.
- [`governed_objects`](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-llama/crates/tn-runtime/src/governed_input.rs#L43) identifies the trusted writers, metadata store, intended use and destinations. The [report contract](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-llama/crates/tn-runtime/src/contract.rs#L7) must match the operation and specify the permitted output.
- Match `max_active_sessions` to `--parallel`. This example uses one slot. The key file holds one approved API key per line.

From the extracted folder on Linux or macOS, run the server with prompt reuse disabled.

```sh
export TN_LLAMA_CONFIG="$PWD/runtime.json"
./bin/tn-llama -m ./model.gguf --host 127.0.0.1 --port 8080 --parallel 1 \
  --jinja --no-context-shift --no-cache-prompt --cache-reuse 0 \
  --no-cache-idle-slots --no-ui --api-key-file ./api-keys.txt
```

On Windows, use PowerShell.

```powershell
$env:TN_LLAMA_CONFIG = (Resolve-Path ./runtime.json).Path
./bin/tn-llama.exe -m ./model.gguf --host 127.0.0.1 --port 8080 --parallel 1 `
  --jinja --no-context-shift --no-cache-prompt --cache-reuse 0 `
  --no-cache-idle-slots --no-ui --api-key-file ./api-keys.txt
```

Once the model loads, `GET http://127.0.0.1:8080/health` returns `{"status":"ok"}`. If the server reports `TN governed startup profile is not satisfied`, check the API key file and the cache and UI flags. This check runs before the server reads `runtime.json`.

## Client setup

Install the client and the OpenAI SDK in a Python 3.12 environment.

```sh
python -m pip install "tn-llama-client[openai]==2026.12.31"
```

For an offline installation, use `./install.sh` on Linux or macOS or `./install.ps1` on Windows from the extracted archive. Both create `.venv` with the client and SDK.

Set `TN_LLAMA_URL` to `http://127.0.0.1:8080` for the local server and supply `TN_LLAMA_KEY` through your secret store. You can also pass `base_url` and `api_key` explicitly. The model alias `portfolio` identifies the loaded deployment. When the client omits `model`, it uses `TN_LLAMA_MODEL` or defaults to `tn-llama`.

Bind the [recipient reader](#recipient-configuration) to the client once for this signed total.

```python
from tn_llama_client.openai import OpenAI

client = OpenAI(reader=reader, model="portfolio")
```

[The application example](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-proto/python/examples/model_chat.py) passes this client to ordinary Python functions. Reuse it for questions about the same source. Close it with `client.close()` or a `with` block. For asynchronous applications, construct `AsyncOpenAI` with the same arguments and await the SDK call.

## Recipient configuration

The recipient sets up `reader` when it selects a signed input. In this example the input carries its policy. The recipient already holds the session keys, the admitted catalog and policy revisions. Its configuration identifies the model's signing identity, its permitted use, and the audience authorized to read the result.

```python
from tn_llama_client import NativeOutputReader

reader = NativeOutputReader(
    session,
    expected_source=source,
    expected_source_view=session.governance(source),
    expected_writer=model_writer,
    carried_policy=True,
    release_use=model_use,
    use=review_use,
    destination="reporting",
    catalog=catalog,
    policy_dag=dag,
    decide=approve_report,
)
```

The TN-Llama server receives the signed input, the public instruction, the intended use and the destination through `/v1/tn/chat/completions`. The server signs the request digest inside its encrypted report. The client checks the signature, source links, policies, expected use, destination and configured tool evidence. It checks the digest against this request before returning the report text. A missing or mismatched digest fails verification.

The server evaluates the signed destination limits before the first model turn. Before opening business data, it matches the selected sections against the deployment's rules. The server enforces any required tools, attribution and source propagation. The client checks which response field may receive `report_html`. Both use the shared Rust evaluator locally.

For native HTTP submissions, use HTTPS outside loopback. The native client defaults to a 600-second socket timeout and a 512 MiB response limit. Set `timeout` and `max_response_bytes` on `GovernedLlamaClient` to adjust them.

## Signed results

The SDK returns ordinary text. To continue governed processing, keep the admitted TN object from the same call.

```python
raw = client.responses.with_raw_response.create(model="portfolio", input="Explain the total.")
report = raw.http_response.extensions["tn"]
text = raw.parse().output_text
```

`report.snapshot` is the signed publication. `reply.tn_source_object_id` and `reply.tn_output_object_id` identify the input and output. The text is the exact `report_html` field, which can contain markup or JSON according to the report contract.

## Supported requests

The adapter uses the official OpenAI Python client. Chat Completions, Responses and text Completions each accept one user text instruction. The client waits for the signed report. Streaming, conversations, generation controls, caller-defined tools and other HTTP endpoints fail locally. The server controls its own tools. The adapter disables retries by default. Catch `openai.APIStatusError` and inspect `exc.code` for the TN denial code. Use HTTPS for remote deployments. Loopback HTTP supports local tests.
