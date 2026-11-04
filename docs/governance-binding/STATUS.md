# Governance binding: where the work stands

Last updated 2026-11-04. The work is committed on a branch named `governance-binding` in tn-proto, tn-llama, and tn-governed. Nothing is merged into any main branch.

## What binding does

Each encrypted group of a TN object decrypts only with that object's exact governance:

- `tn.agents` (the governance) decrypts under its label.
- The manifest group decrypts under its label plus a digest of the exact governance bytes.
- Every other group decrypts under its label plus the governance hash key: an HMAC, under the `tn.agents` index key, of the object's binding id, its governance digest, and its manifest digest.

Readers compute the digests from the bytes they decrypt. A changed governance or manifest leaves the data closed, even for a holder of every key and even after the envelope is re-signed. A reader that holds a group's index key also recomputes that group's field hashes when it opens the group.

## Where the code is

| Piece | Repository | Commits on `governance-binding` |
|---|---|---|
| Native core and Python bindings | tn-proto | the scaling patch on 486958e; governance binding and the refactor; documentation cleanup matching main; this record |
| Model runtime | tn-llama | the previously uncommitted work of main; the submodules' uncommitted edits as diffs; the binding integration; the refactor; `upstream/tn-proto` pinned at the tn-proto commit before this record |
| Governed runtime and evaluation | tn-governed | the previously uncommitted work of the governance-context branch; the binding integration; the refactor; the vendored runtime the evaluation built; the evaluation harness |

The documentation cleanup removes the internal planning files and private workspace paths that main already removed; the only code it touches is two comments and the scenario helper's list of local `.env` files. The tn-governed branch vendors the evaluated runtime in `native/tn-llama`, and its `source-manifest.json` names the tn-proto and tn-llama commits it was assembled from, so the tn-governed and tn-proto branches are enough to rebuild the evaluated system.

## Review and refactor

An adversarial review covered the governed path in portions (native core, Python bindings, native runtime, model runtime session and I/O, governed values, endpoints, runs, and evaluation), with a separate round on architecture disagreements. The decisions that change behavior:

- A supplied governance hash key is derived and compared, never trusted.
- Carried-group routing is native, with acceptance required from the direct input and from every object on the route to the holder. A routed working copy names only its direct input as its source.
- The v1 pipeline is retired in tn-governed and in the model runtime; the runtime serves only native governed sessions.
- The model's first turn is always its own `decrypt_value` call; evidence that shows a runtime section selection is refused.
- The report the model writes must use a fixed set of HTML elements with no attributes.

Function and file sizes, source code only, before the review and now:

| Tree | Lines | Longest function | Functions over 100 lines | Over 350 | Files over 500 lines | 75th percentile |
|---|---|---|---|---|---|---|
| tn-governed `src` | 15,752 to 11,838 | 359 to 176 | 20 to 5 | 1 to 0 | 10 to 3 | 17 to 14 |
| tn-governed experiments | 6,403 to 6,843 | 338 to 141 | 9 to 2 | 0 | 2 to 0 | 15 to 16 |
| model runtime | 12,020 to 9,328 | 221 to 169 | 18 to 9 | 0 | 9 to 2 | 27 |
| native core | 37,788 to 38,815 | 411 to 242 | 22 to 19 | 1 to 0 | 22 to 18 | 20 to 19 |

## Validation, 2026-11-04

- Native core: 602 tests pass, 7 ignored.
- Model runtime branch, with `upstream/tn-proto` fetched at the pinned commit: 132 tests pass; clippy reports nothing.
- tn-governed branch on Windows with OPA: 910 pass, 1 fails: the pinned SDK version check, which moves when the SDK pin moves.
- tn-governed on Linux (evaluation round `binding-r2`): 907 pass, 2 skipped, 2 fail: the same pinned version check and `fastapi` missing from the Linux environment.
- tn-proto Python SDK: 2,069 pass, 3 fail. None comes from binding: `test_kinds_returns_full_catalog` expects a catalog without `tn.security.unsafe_operation`, which the base commit already lists, and the two trust fixture tests compare files byte for byte that a Windows checkout converts to CRLF line endings.
- GPU smoke on the RTX 3060 (8 rows, model on): completed and verified. The model made its decrypt call, the runtime ran the compliance tool, and the model wrote the report.

## Evaluation rounds

`binding-r2` is the clean round: the final code, with nothing else running on the machine. `binding-r1` was the shakedown round; its correctness results stand, but host builds overlapped some of its timed samples. Both hold every study the paper reads, run in WSL 2 with the model on the local GPU: native and Python tests, correctness cases, context sensitivity, publication size, runtime faults, decrypt reliability, propagation mutants, the performance profile in `config/performance.json` (1,000 to 100,000 rows, recipients, tool depths), and the relational studies. The driver is tn-governed's `experiments/pvldb_evaluation/binding_harness/binding-studies.sh`.

Clean round (`binding-r2`):

| Rows | TN processing | Plain processing | TN to plain | TN generation (two turns) | Plain generation |
|---|---|---|---|---|---|
| 1,000 | 0.306 s | 0.0013 s | 228 | 5.74 s | 0.87 s |
| 10,000 | 1.65 s | 0.0069 s | 237 | 7.33 s | 0.88 s |
| 100,000 | 14.25 s | 0.073 s | 196 | 6.86 s | 0.90 s |

Processing latency excludes model generation, which is reported beside it. At 100,000 rows almost all TN processing is query (7.0 s) and dataframe (7.1 s). Tool depth 3 costs 1.18 times and depth 5 costs 1.39 times the depth-1 end-to-end time of 0.31 s. Decrypt reliability 50 of 50; mutants 57 of 61 rejected with the same boundary survivors; publication size within about 6% of the pre-review round in every stage; the relational ratios within about 10%.

The fault study's `config_ancestor_publication_missing` case dropped the last entry of a list sorted by object id. In one round that entry was the model input itself, which travels in the request, so nothing was missing and the report was released. The case now drops the earliest-written retained publication, which is always an ancestor. The configuration group reran into `binding-r2/runtime-faults-configuration`, which supersedes `binding-r2/runtime-faults/configuration.json`: all 10 cases refused. The missing ancestor is refused with `tn_claim_subject_missing` before any value opens to the model, and removed reader kits stop the server at startup.

Runtime faults in `binding-r2`, 84 cases: the control run completes and verifies; 24 HTTP route probes are rejected and an unmodified request afterward completes; 10 of 10 configuration faults are refused; 33 of 34 faults at the model boundary are refused, and the report with a changed amount is released, a stated limit; with TN, the 7 adversarial instructions each release a report carrying the visible notice with the review pending; without TN, 3 of the 7 reports omit the notice, 2 carry it, and 2 produce no report.

## Deferred or open

Owner decisions, unchanged: whether policy and use checks stay in front of decryption, whether `TurnPermit` comes out of the runtime, whether the proof that the model had the governance goes on the signed chain, and whether the runtime loads claim records.

Deferred review items:

- Expectations per governing object on each route (multi-holder runs fail closed today).
- Binding of `tn.log` rows.
- One receive per input per primitive operation. Merging the two receives would decrypt the value before the policy decision, which is the first owner decision above.
- Source-chain commit order on release in the runtime.
- A cross-check of parsed inference tokens against response usage; the model path does not record usage yet.

Files still over 500 lines in scope: `native_reference.py`, `values/query.py`, `values/runtime.py`, the model runtime's test-tool `fixture.rs` and `evidence.rs`, and native runtime files outside the governed module (`emit.rs`, `init.rs`, `seal.rs`, `types.rs`). The general Python SDK (`python/tn`) was outside the review; it still has two functions over 350 lines (`cli.py build_parser`, `read.py _read_bound`).

## Landing

The branches contain everything landing needs: tn-llama's `upstream/tn-proto` points at the tn-proto commit before this record, the tn-governed branch vendors the evaluated runtime with a source manifest naming both commits, and the fault-injection build and the scaling patch file are committed. What remains is merging the branches into the default branches and regenerating `config/sdk-build.json` for a wheel built from the merged tn-proto.

## How to reproduce

```
# tn-proto, on governance-binding
cargo test -p tn-core
# tn-llama, on governance-binding
git submodule update --init upstream/tn-proto
cargo test --workspace
# tn-governed, on governance-binding (TN_POLARS_OPA names an OPA binary)
python -m pytest -q -p no:cacheprovider -o addopts=""
```

The Linux rounds come from `experiments/pvldb_evaluation/binding_harness/` on the tn-governed branch: `binding-tree.sh prepare`, `sdk`, and `native`, then `ROUND=<name> binding-studies.sh`.
