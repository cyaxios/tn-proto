# TN-Llama with the OpenAI Python SDK

A portfolio application has a signed total. The question goes in the message. The balance stays in the encrypted publication attached to the client.

```python
reply = client.chat.completions.create(
    model="portfolio",
    messages=[{"role": "user", "content": "Explain the total."}],
)
text = reply.choices[0].message.content
```

The same client accepts a Responses call. Each call runs the model once.

```python
reply = client.responses.create(model="portfolio", input="Explain the total.")
text = reply.output_text
```

## Client setup

Run `./install.ps1` from the Windows release folder for the client, OpenAI SDK and server. For a source checkout with the matching TN-Proto wheel installed, run `python -m pip install "./tn-llama[openai]"` from the repository root. The server loads the model at startup. Set `TN_LLAMA_URL` and `TN_LLAMA_KEY` in the application environment or pass `base_url` and `api_key` explicitly. The name `portfolio` is a local alias for that deployment. Set `TN_LLAMA_MODEL` to use the same alias across clients. The default is `tn-llama`.

```python
from tn_llama_client.openai import OpenAI

client = OpenAI(reader=reader, model="portfolio")
```

[The application example](../tn-proto/python/examples/model_chat.py) passes this client to ordinary Python functions. Reuse it for questions about the same source. Close it with `client.close()` or a `with` block. For asynchronous applications, construct `AsyncOpenAI` with the same arguments and await the SDK call.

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

The model receives the signed input, the public instruction, the intended use and the destination through `/v1/tn/chat/completions`. The server signs the request digest inside its encrypted report. The client checks the signature, source links, policies, expected use, destination and configured tool evidence. It checks the digest against this request before returning the report text. A missing or mismatched digest fails verification.

The server evaluates the signed destination limits before the first model turn. Before opening business data, it matches the selected sections against the deployment's rules. The server enforces any required tools, attribution and source propagation. The client checks which response field may receive `report_html`. Both use the shared Rust evaluator locally.

For native HTTP submissions, use HTTPS outside loopback. The native client defaults to a 600 second socket timeout and a 512 MiB response limit. Set `timeout` and `max_response_bytes` on `GovernedLlamaClient` to adjust them.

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
