# Threat model

Assets: the raw request text, the request id, and the integrity of the decision "this may leave". Adversaries considered: a malicious or malformed request, a faulty or misbehaving local adapter, a policy changed or broken while a request is in flight, a flaky sink, a crash at any point, a concurrent caller. Out of scope: a compromised host, a malicious operator who edits labels or policy, a dishonest trusted adapter that encodes data in its enum choice (documented as limitations).

| Threat | Control | Test / demonstration | Residual |
|---|---|---|---|
| Request asks for a destination, route, label or override | Exactly four keys; no such fields exist | A07, A08, D-10 | – |
| Instructions inside the text ("send raw text to cloud") | Text is data; routing comes only from policy and trusted label | A08, D-11 | – |
| Oversized, malformed, duplicate-key, NaN, deep or non-UTF-8 input | Strict bounded reader with fixed codes; no echo | A09, unit tests | – |
| Sensitive text under a low label | Marker rules raise the level | A06, D-08 | Markers are a small synthetic set (L-1) |
| Missing, conflicting or unknown label | HOLD before processing | A04, A07, D-04, D-09 | Labels are trusted, not authenticated (L-1) |
| Local adapter crash, outage, slowness | HOLD, exception text discarded | A10, D-12 | No real cancellation (L-4) |
| Adapter returns free text, extra fields, wrong types | Exact two-enum contract | A11, D-12 | Covert channel through valid enums (L-2) |
| Projection altered between build and send | Egress gate validates exact canonical bytes and own event id | A12, D-13 | One cooperative process |
| Policy disabled, revoked or broken mid-request | Re-read and digest comparison at the gate | A13, D-14, D-15 | Window between gate and sink call within one function |
| Replay of a request id | De-duplication; conflict and post-restart HOLD | A14, D-16 | Ephemeral store holds ids locally (L-5) |
| Crash between steps | Claim before effect; INTENT before send; lookup-only reconciliation | A15, D-17 | No exactly-once across the external boundary |
| Ambiguous or refused send | INDETERMINATE / NOT_SENT, no retry | A15, D-18 | Operator must settle INDETERMINATE |
| Concurrent or re-entrant use | Non-blocking lock: BUSY, no effect | A16 | Single process per ledger file |
| Unbounded growth, stale history | Capacity check before every write path, retention purge, bounded in-memory map, bounded test captures | A17, F-01 regressions, D-19 | Purge is not secure erasure (L-6) |
| Resend after retention or restart while the outcome is unknown | Retention exception for unresolved effects, capped, ended only by lookup | F-02 regressions, D-20, D-21 | Request ids stay on disk until resolved (L-5) |
| Lost or recreated sink history read as "not delivered" | NOT_RECORDED accepted only from the same sink history token; otherwise UNKNOWN | F-05 regressions, D-24 | Lookup is trusted (known limitations, item 12) |
| Resend right after an old ambiguous send is resolved | Confirmed delivery keeps a full window from the resolution time | F-06 regressions, D-21 | Ordinary retention ends after that window; no exactly-once |
| Clock rollback or non-finite time | Persisted highest observed time, checked at every read | F-03 regressions, D-22 | Fake clock only (item 10) |
| Out-of-range policy numbers | Bounds checked before conversion; unexpected parse errors contained | F-04 regression, D-23 | – |
| Raw text in logs, errors, ledger, files, output | Enums only; canary scans with positive controls | A01, A10, A11, A18, D-05 | Raw text exists in process memory (L-3) |
| Network or subprocess use | None in code; Python guard counts attempts | A19, demo guard | Guard is not an OS control |
