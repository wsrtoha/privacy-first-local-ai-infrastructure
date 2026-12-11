# Privacy-First Local AI Infrastructure (synthetic lab)

[![ci](https://github.com/wsrtoha/privacy-first-local-ai-infrastructure/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wsrtoha/privacy-first-local-ai-infrastructure/actions/workflows/ci.yml?query=branch%3Amain)

A small, offline lab for one question: **when text must be processed with AI help, how do you keep the raw text local and let only a minimal, typed result leave – and prove that nothing else did?**

A request carries text and a purpose. A trusted label (from a separate store, never from the request) and a few marker rules decide its class: PUBLIC, INTERNAL, RESTRICTED or UNKNOWN. A simulated local adapter processes the text and may answer only with two enum values. For one purpose and the two lowest classes, a fixed four-field projection may go to a simulated external sink: category, priority, schema version and an event id minted inside the boundary. Before it leaves, an egress gate re-reads the policy and re-validates the exact bytes. Everything else stays local or stops. The audit ledger records enums, never text.

It runs on the Python 3.11+ standard library and SQLite. No network, no subprocess, no real model, no real service.

> **Scope and maturity.** This is a synthetic lab, not a product, a deployment or a data-loss-prevention system. The local model and the external service are in-process fakes, and the labels are synthetic fixtures. No real text or provider is involved. The typed projection is a one-way bridge, not encryption or anonymization: the enum values themselves say something about the input. Python-level guards are not an operating-system sandbox. The design is informed by the author's personal automation system, but no code, configuration or data from it is included, and no result here is a measurement of it.

## Example in action

The demonstrations send synthetic requests through the egress gate and count every adapter call, sink call and stored byte. They run offline:

```
python3 demo/run_demos.py
```

Excerpt (rows D-03, D-04, D-14, L-1) from the committed [`demo/results/summary.md`](demo/results/summary.md):

| Id | Outcome | Check |
|---|---|---|
| D-03 | PASS | RESTRICTED derive_status: processed locally, nothing sent |
| D-04 | PASS | UNKNOWN label: HOLD before the local adapter |
| D-14 | PASS | kill switch, revoked route or broken policy between decision and egress: HOLD, sink 0 |
| L-1 | LIMITATION | a wrong trusted PUBLIC label on sensitive text without markers is believed (enums are sent) |

Full run: 28 checks, 23 PASS, 5 documented LIMITATION, 0 FINDING, 0 FAIL.

## Architecture

```mermaid
flowchart TD
  REQ[/"request JSON<br/>(untrusted, bounded)"/] --> V[strict parse<br/>exact keys, size, UTF-8]
  LBL[("trusted label store<br/>(fixture, not from request)")] --> C
  V --> C[classify<br/>label + markers only raise]
  POL[("policy snapshot<br/>default deny, ceiling")] --> R
  C --> R{route}
  R -- UNKNOWN / denied --> H[HOLD]
  R -- LOCAL_ONLY or EMIT --> L[fake local adapter<br/>typed enums only]
  L -- invalid / failure / deadline --> H
  L -- LOCAL_ONLY --> LO[LOCAL_ONLY result]
  L -- EMIT --> P[build projection<br/>4 fixed keys]
  P --> G{egress gate<br/>policy re-read, route,<br/>exact bytes}
  G -- fails --> H
  G -- passes --> I[(INTENT committed)]
  I --> S[recording fake sink]
  S --> E[EMITTED / NOT_SENT / INDETERMINATE]
  V -- invalid --> X[REJECTED]
  subgraph Ledger [content-free ledger]
    AUD[(events: enums only)]
    EFF[(effects: state + projection)]
    SEEN[(seen: synthetic ids, ephemeral)]
  end
  H -.-> AUD
  LO -.-> AUD
  E -.-> EFF
```

Source: [`architecture/components.mmd`](architecture/components.mmd).

## What it does

| Step | Where | Rule |
|---|---|---|
| Parse | `request.py`, `strictjson.py` | One JSON object, at most 8192 bytes, text at most 4096 UTF-8 bytes, exactly four keys. Duplicate keys, unknown keys, NaN, wrong types, invalid UTF-8 and deep nesting are refused with a fixed code; input is never echoed. There is no field for a destination, provider, route, label or override. |
| Policy | `policy.py` | Immutable snapshot, default deny, with a built-in ceiling: RESTRICTED and UNKNOWN can never be routed out and `summarize_local` can never emit. A policy file can only remove permissions. Disabled, stale or unreadable policy means HOLD. |
| De-duplicate | `boundary.py`, `ledger.py` | A request id may be used once. The same id with the same content returns DUPLICATE; with different content, HOLD. After a restart the content can no longer be compared, so a reused id is HOLD. |
| Classify | `classify.py` | Trusted label from a separate store; conflicting or missing labels mean HOLD. Fixed marker rules can only raise the level. UNKNOWN means HOLD before any processing. |
| Process locally | `adapters.py`, `projection.py` | The local adapter's answer must be exactly `{category, priority}` with known enum values. Failures, malformed answers and a missed simulated deadline mean HOLD. |
| Egress gate | `boundary.py` | Immediately before sending: policy re-read and compared by content digest, route re-checked, exact projection bytes re-validated. Any difference means HOLD with no sink call. |
| Send once | `boundary.py` | INTENT is committed before the sink call. A refused send is NOT_SENT; an ambiguous one is INDETERMINATE. Nothing is retried. After a restart, INTENT is settled by asking the sink, never by sending again. |

## Run it

```
python3 -m unittest discover -s tests -v        # acceptance matrix A01-A21 and unit tests
python3 demo/run_demos.py                       # 28 deterministic checks, writes demo/results/
python3 -m privlab decide < request.json        # one decision with the shipped fixtures
python3 tests/privacy_scan.py --self-test && python3 tests/privacy_scan.py
```

## Validation evidence

The candidate passes 45 tests (21 acceptance cases A01-A21, 8 unit tests and 16 regression tests from review) and 28 demonstration checks (23 PASS, 5 documented LIMITATION, 0 FINDING, 0 FAIL). Both run on CPython 3.11, 3.12 and 3.13, including a run as an unprivileged user without network. Each case asserts the decision and the absence of unwanted effects. It checks local adapter calls, sink calls, exact outbound bytes, ledger rows and files on disk, which are scanned for a synthetic canary. A second AI provider reviews the exact archive before any release. See [docs/test-coverage.md](docs/test-coverage.md).

## What it does not do

No real model, no real network enforcement, no secure erasure, no protection from a compromised host or a dishonest trusted adapter, no general detection of personal data or secrets, no exactly-once delivery. The full list, each with a demonstration where possible: [docs/known-limitations.md](docs/known-limitations.md).

## Documents

- [docs/architecture.md](docs/architecture.md) – pipeline, states, what is persisted
- [docs/threat-model.md](docs/threat-model.md) – threats, controls, tests, residual risk
- [docs/safety-boundary.md](docs/safety-boundary.md) – what the lab can and cannot touch
- [docs/maturity-matrix.md](docs/maturity-matrix.md) – what is tested here and what is not
- [docs/known-limitations.md](docs/known-limitations.md)
- [docs/evidence-provenance.md](docs/evidence-provenance.md) – what is synthetic and where design ideas came from
- [docs/test-coverage.md](docs/test-coverage.md), [docs/review-history.md](docs/review-history.md)
- [contracts/](contracts/) – request, policy and projection schemas with examples

## Authorship

Architecture, requirements and acceptance scenarios: the author, with an engineering specification drafted by a second AI provider. Implementation: AI-assisted (Claude). Review: a second AI provider (ChatGPT) reviews the exact archive before any release.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
