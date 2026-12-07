# Architecture

Diagram: [architecture/components.mmd](../architecture/components.mmd), also embedded in the README.

## Parts

| Part | File | Role |
|---|---|---|
| Strict reader | `privlab/strictjson.py` | Bounded JSON parsing; fixed error codes; canonical serialization |
| Request contract | `privlab/request.py` | Exactly four keys; synthetic request id token; size limits |
| Classification | `privlab/classify.py` | Trusted label store, marker rules that only raise |
| Policy | `privlab/policy.py` | Immutable snapshot, built-in ceiling, content digest |
| Adapters | `privlab/adapters.py` | Fake local adapter with fault modes; recording fake sink with lookup |
| Projection | `privlab/projection.py` | Adapter-output validation; the four-field projection; exact-bytes check |
| Boundary | `privlab/boundary.py` | The pipeline, the egress gate, de-duplication, reconciliation |
| Ledger | `privlab/ledger.py` | SQLite: events, effects, ephemeral seen table, meta |
| Guard | `privlab/guard.py` | Python-level tripwire for sockets and subprocesses in tests and demos |
| Lab, CLI | `privlab/lab.py`, `privlab/cli.py` | Wiring in a temporary directory; one-shot decision from stdin |

## Pipeline

1. **Lock.** One call at a time per boundary. A concurrent or re-entrant call returns HOLD/BUSY without reading or writing anything.
2. **Clock.** Time comes from an injected fake clock. The boundary keeps the highest time it has ever observed and stores it in the ledger. Every clock read counts: at the start, after the local adapter, at the egress gate and during recovery. A non-finite time, or one below that mark, returns HOLD/CLOCK_ANOMALY. Before a claim, nothing is written; after a claim, the request is closed as HOLD with no effect.
3. **Purge.** Rows older than the retention window are deleted (events, de-duplication entries, settled effects), with one exception, described under "Retention exception" below.
4. **Capacity.** If any persistent table holds `max_events` rows, the request returns HOLD/CAPACITY before parsing: no row, no effect. Every write path (invalid input, policy failure, duplicate, label or route denial, claim) comes after this check, and each request adds at most one row per table.
5. **Parse.** Invalid input: REJECTED/INVALID_INPUT, recorded as an enum event without any part of the input.
6. **Policy.** Read and validated; disabled, stale or unreadable: HOLD. This writes one audit event (decision and reason enums, purpose enum) and nothing else: no claim, no effect, no request content.
7. **De-duplicate.** By the synthetic request id (see "State").
8. **Classify.** Trusted label; missing or conflicting: HOLD. Markers raise the level. UNKNOWN: HOLD.
9. **Route.** From the policy table; no entry: HOLD/ROUTE_DENIED. If the retention exception is full (`max_unresolved`): HOLD/UNRESOLVED_LIMIT, nothing written.
10. **Claim.** An event id is minted by an id source that does not see the request. The request id is claimed (seen row, PENDING) before any effect.
11. **Local adapter.** Exceptions, a missed simulated deadline or an answer that is not exactly two known enum values: HOLD. The exception message is never kept.
12. **LOCAL_ONLY routes stop here.**
13. **Projection and egress gate.** The projection is built from the validated enums and the minted id. Then the gate repeats four checks on fresh reads. The policy content digest must equal the one used for the decision. The route must still be EMIT, and the class must be PUBLIC or INTERNAL. The exact bytes must be the canonical four-field object with this event id.
14. **Send once.** INTENT is committed with the projection bytes, then the sink is called once. Accepted: RECORDED. Refused: NOT_SENT. Anything else: INDETERMINATE. No retry.

## States

Decision: EMITTED, LOCAL_ONLY, DUPLICATE, HOLD, REJECTED, each with a reason enum. Effect: INTENT → RECORDED | NOT_SENT | INDETERMINATE.

A duplicate of a request whose effect is still INTENT or INDETERMINATE (or whose claim is still PENDING) returns HOLD/SINK_INDETERMINATE with the original event id, never a second send.

Reconciliation runs when a boundary starts (and, if it could not complete then, at the start of the next request). Each INTENT and each INDETERMINATE effect is settled by asking the sink about that event id: recorded → RECORDED, not recorded → NOT_SENT, no answer → INDETERMINATE (unchanged). Nothing is sent again. `Boundary.resolve()` runs the same lookup-only settlement on demand. A request left PENDING is closed with an event: EMITTED if its effect was recorded, otherwise HOLD (SINK_NOT_SENT, SINK_INDETERMINATE or INTERRUPTED).

## What is persisted

| Table | Content | Exported |
|---|---|---|
| events | sequence, minted event id (or none), time, purpose enum, class enum, decision enum, reason enum, policy version | yes |
| effects | event id, effect state, the validated projection bytes, policy version and digest, times, sink history token | state only |
| seen | synthetic request id, event id, decision, time of the latest decision – the ephemeral de-duplication store | never |
| meta | highest observed clock time | no |

## Retention exception

A request whose outcome is unknown must never be sent again. Its effect is INTENT or INDETERMINATE, or its claim is still PENDING. For such a request, purge keeps exactly two rows after the retention period. The exact fields:

| Row | Fields kept |
|---|---|
| seen | synthetic request id, minted event id, decision enum, time |
| effects | minted event id, state enum, projection bytes (cleared to empty once past retention), policy version, policy content digest, created and updated times, sink history token |

The event id links the two rows. The policy version and digest record which policy allowed the send. The sink history token names the sink instance the effect went to: one random value per sink, the same for every effect, never derived from a request. Nothing else about the request is kept: no text, no label, no sink output, no digest of the request.

The set is capped by `Limits.max_unresolved` (default 100); at the cap a new request that would need a claim is HOLD/UNRESOLVED_LIMIT with no write and no effect. It ends only by explicit resolution (reconciliation at start or `Boundary.resolve()`, both lookup-only). Two rules govern resolution:

- RECORDED from the sink is accepted as proof of delivery. The request's seen row then takes the resolution time. For a full retention window counted from the resolution, not from the original claim, the same request stays a duplicate. It gets DUPLICATE/OK with the original event id, or HOLD/DUPLICATE_UNVERIFIABLE after a restart. After that window, ordinary retention applies and the id may be used again. There is no exactly-once claim.
- NOT_RECORDED is accepted as proof of non-delivery only from the same sink history the effect was sent to. A recreated or replaced sink, whose history token differs, cannot know, and its answer is treated as UNKNOWN: the effect stays unresolved. Once an effect is proven NOT_SENT, a duplicate is answered HOLD/SINK_NOT_SENT, and the lab never retries. A new request id may be used at once; the same id may be used again after its window, counted from the original claim.

The lookup itself is trusted: the lab assumes the sink answers truthfully for its own history. There is no silent expiry. Purge is logical deletion, not secure erasure, and the seen table is never exported.

No raw text, adapter output text, exception message or hash of the input is written. In memory, a keyed digest of (purpose, text) under a per-process random key lets the boundary compare two requests with the same id. The digest is never written or returned. It is lost on restart, which is why a reused id after a restart is HOLD.
