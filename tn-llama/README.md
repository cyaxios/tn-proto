# TN-Llama

An application can ask “What color is the sample?” with a [Chat Completions or Responses call](#chat-completions-and-responses). The TN-Llama client attaches the encrypted sample to the question. The answer comes back in a signed report that identifies the sample and carries its policy.

## Local example

From the repository root, install the client in an [active environment](../docs/install.md#python-packages). Install from this checkout to access the signed report as `reply.tn`.

```sh
python -m pip install "./tn-llama[openai]"
```

Extract the [CPU server](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31) for your platform. Run [the example](../examples/llama_chat.py) with the executable and a trusted GGUF model that supports tool calls. TN-Llama checks the policy before the model can read the color. This run used Qwen3.5-0.8B Q8_0.

```sh
python examples/llama_chat.py /path/to/bin/tn-llama /path/to/model.gguf
```

On Windows, use `bin/tn-llama.exe`. The [setup code](../examples/llama_local.py) creates temporary keys, signs the sample `{"color": "blue"}` and signs a record that tells the server which policy applies to the sample. It starts a local server and closes it after the call.

The [policy](../examples/llama_local.py) permits “Reading a color for the display.” It requires the model to submit the color as one word. TN verifies the signed report. The example then compares the answer with `blue` before displaying or forwarding it. The first line shows part of the encrypted input. The next two show the encrypted report and its policy. Each excerpt contains the last 48 Base64 characters.

```text
Encrypted input ACAWaKvPKH5HGH0GoOJRocbBp6rJo6Z/JkFhiZ/9tbPFDw==
Encrypted report cErn+XOly5uf5iSIQyUmo5KfIAfPI++iYzyQ/AMI+HCn6So=
Encrypted policy y6EEc9TDNzA8SHZoRjY2r/FXJy6GlKqdTQZBuqy7tyuwohvW
Report text blue
```

Append `--wire` to print the full signed report as JSON. [Verify the captured messages](../docs/protocol.md#captured-messages) without a model.

## Client setup

The application gives the client a reader ([`tn_llama_client.NativeOutputReader`](python/tn_llama_client/clients.py)) for each signed input. It configures the reader with the recipient's TN session and keys, the signed input, its policy record and the identity trusted to sign reports. The client sends the encrypted sample from the reader. The reader verifies the reply.

In this example, [`local_reader`](../examples/llama_local.py) configures the reader, starts the server and returns the reader, server address and API key.

## Chat Completions and Responses

Run this from the repository root with the executable and model paths from the local example. The client expects `model="tn-llama"` by default. The question goes in `messages`. The client attaches the signed sample separately.

```python
from pathlib import Path
from examples.llama_local import local_reader
from tn_llama_client.openai import OpenAI

server = Path("/path/to/bin/tn-llama").resolve()
model = Path("/path/to/model.gguf").resolve()
question = "What color is the sample? Answer in one word."

with local_reader(server, model) as (reader, url, key):
    with OpenAI(reader=reader, base_url=url, api_key=key) as client:
        reply = client.chat.completions.create(
            model="tn-llama", messages=[{"role": "user", "content": question}],
        )
        text = reply.choices[0].message.content
```

For the Responses API, replace the call and text extraction inside the same client block.

```python
reply = client.responses.create(model="tn-llama", input=question)
text = reply.output_text
```

## Signed results

The client verifies the server's signature and checks that the report belongs to this request. It checks the source and policy, then matches the reply's ID, source ID and answer text to the signed report.

`text` is the answer for display. For each supported call, the TN client keeps the [verified report](../docs/wire/report.json) in `reply.tn`. For an authorized recipient, send the original signed bytes.

```python
wire = reply.tn.forward()
```

Use the original reply to access the report. Copying the SDK response or exporting it to JSON leaves out the signed message.

## CODASPY policy change

The live CODASPY test sent the [email draft](../README.md#tn-llama) from case `peep-3505` to TN-Llama running the Laguna-S-2.1 model. The SDK’s `NativeOutputReader` keeps the signed input in `reader.expected_source`. Both sizes include the encrypted policy and signature.

```python
print("Signed input", len(bytes(reader.expected_source)), "bytes")
print("Signed reply", len(reply.tn.forward()), "bytes")
```

```text
Signed input 8890 bytes
Signed reply 6157 bytes
```

The next request carried the same rules in a newly signed message. The application sent no separate policy update.

The policy author added this instruction.

> Record the review in the internal audit log.

While TN-Llama was running, the application supplied the new signed policy and a signed record identifying which input it governed. The model received the new instruction but wrote prose outside the required report. TN-Llama returned `tn_model_prose_not_allowed` and withheld the report.

When the application submitted a newly signed input under the superseded policy, TN-Llama returned `tn_governed_use_denied` before calling the model.

## Recipient configuration

The server has keys to read the input. The application has separate keys to read the report. Its reader checks the report's source, policy, signer, purpose and destination before opening the answer.

For an existing server, set `TN_LLAMA_URL` and `TN_LLAMA_KEY` in place of the explicit `base_url` and `api_key` arguments. The client reads `TN_LLAMA_MODEL` to override the default model name. Use the same name in `create()`. For asynchronous requests use `AsyncOpenAI` and await `create`.

## CPU server

The API key authenticates the HTTP request. The server needs keys to open the permitted input fields and a separate signing key for reports. Use the [platform archive](https://github.com/cyaxios/tn-proto/releases/tag/v2026.12.31) and your deployment's approved GGUF model, private API key file and runtime configuration.

- In [`runtime.json`](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-llama/crates/tn-runtime/src/config.rs#L52), use version `tn.llama.runtime.v2`, the model's approved SHA-256 hex digest in `model_sha256`, and absolute paths for the keys and logs. The [example configuration](../examples/llama_local.py) sets `input_index_key_path` and `output_index_key_path` for the two index keys, `audit_path` for the audit file and `raw_trace_dir` for the trace directory.
- In `runtime.json`, [`governed_objects`](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-llama/crates/tn-runtime/src/governed_input.rs#L43) lists trusted writers, the intended use and destinations. Its `metadata_store_path` points to the file that holds the signed records that link each input to a policy. The [`report_contract` setting](https://github.com/cyaxios/tn-proto/blob/v2026.12.31/tn-llama/crates/tn-runtime/src/contract.rs#L7) specifies the allowed input fields, operation and permitted output.
- Match `max_active_sessions` to `--parallel`. This example uses one slot. The key file holds one approved API key per line.

The server requires prompt reuse to be disabled. From the extracted folder on Linux or macOS, run the server with these settings.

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

## Supported requests

The adapter uses the official OpenAI Python client. Chat Completions, Responses and text Completions each accept one user text instruction. The client waits for the signed report. Structured output parsers, streaming, conversations, generation controls, caller-defined tools and other HTTP endpoints fail locally. The server controls its own tools. The adapter disables retries by default. If the request fails with `openai.APIStatusError`, inspect [`exc.code`](python/tn_llama_client/_openai_transport.py). For example, `tn_verification_failed` means the client could not verify the signed report. Use HTTPS for remote deployments. Loopback HTTP supports local tests.
