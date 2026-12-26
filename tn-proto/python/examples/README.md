# Signed portfolio reports

A caller sends private position values and needs a total in cents. The analyst can read the positions. The caller should receive only the total and a signed reference to the request.

Run these files from this directory with the TN packages installed. Each run creates temporary local keys.

| Task | Example | Result |
| --- | --- | --- |
| Return a total under a configured policy | [python portfolio_reply.py](portfolio_reply.py) | Each peer takes a turn as analyst and returns 3900 cents. |
| Combine inputs from different writers | [python portfolio_join.py](portfolio_join.py) | The signed report references both source messages. |
| Prepare a TN-Llama request offline | [python model_request.py](model_request.py) | The client prints the request digest without contacting a server. |

## Request handling

[The setup](_portfolio.py) assigns each peer a signing identity, grants group access and configures decisions. The handler receives a workflow bound to those decisions.

```python
work = analyst.workflow(receive="analysis", release="report")
reply = handle(work, request.forward())
```

In [`handle`](portfolio_reply.py), `work.receive` verifies the message and applies the configured decision before opening the positions. The application computes the total. `positions.derive` builds a new working value containing only the supplied fields. It retains the policies, catalog bindings and signed source references. Unopened groups stay with the input.

`work.release` applies the configured rule and the handler’s request check before signing. The output type names the report. The rule checks which fields it contains. TN handles encryption, governance compression and any configured local policy reuse. The application transports the bytes.

## Publication choices

| When | Call |
| --- | --- |
| Originating a signed value | `session.create(fields, policy)` |
| Relaying an unchanged publication | `data.forward()` |
| Returning a linked result | `data.derive(kind, fields, inputs=[other])`, then `work.release(result)` |
| Creating groups under the same policies and catalog bindings without source links | `data.policy_output(kind, groups)` |

Receive all inputs to `derive` in the same session. Local edits keep the last signed source. Release the edits first if the report must reference that version.

## Model transport

Use `GovernedLlamaClient.submit_model` for an HTTP request or `build_model_request` for an application-managed transport. Pass the encrypted response to a configured `NativeOutputReader.open` for verification and admission. Keep private fields inside the signed object. The prompt travels separately.
