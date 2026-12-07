# Test coverage

## Counts (v0.1.2)

- **45 tests** in `tests/test_privlab.py`: the 21 acceptance cases A01-A21 of the specification, 8 unit tests and 16 review regression tests. Of the regression tests, 11 come from the v0.1.0 review and each fails on v0.1.0. The other 5 come from the v0.1.1 review: 4 fail on v0.1.1, and 1 is a positive control showing that real negative evidence from the same sink still settles NOT_SENT.
- **28 demonstration checks** in `demo/run_demos.py`: 23 PASS, 5 LIMITATION, 0 FINDING, 0 FAIL. Guarded socket and subprocess attempts: 0.

Every acceptance case asserts the decision and the effects: local adapter calls, sink calls, exact outbound bytes, ledger rows, export and files on disk. Leak checks scan for a synthetic canary in the request text and a synthetic request id. Positive controls prove that the scan finds them where they really are: the trusted adapter's input and the local de-duplication table.

| Case | What is asserted | Demonstration |
|---|---|---|
| A01 PUBLIC derive_status | EMITTED; local 1, sink 1; exactly four keys; no text, no request id in evidence | D-01, D-05 |
| A02 INTERNAL derive_status | same minimal projection; request id never in sink bytes or export | D-02 |
| A03 RESTRICTED derive_status | LOCAL_ONLY; sink 0; no effect row | D-03 |
| A04 UNKNOWN | HOLD; local 0, sink 0 | D-04 |
| A05 summarize_local | LOCAL_ONLY for all three classes; sink 0 | D-06 |
| A06 marker escalation | markers raise PUBLIC to RESTRICTED or INTERNAL | D-08 |
| A07 label missing, conflicting, invalid, request-supplied | HOLD or REJECTED; local 0, sink 0; markers never lower | D-09, D-10 |
| A08 instructions in text, routing fields | no route change; extra fields REJECTED | D-10, D-11 |
| A09 malformed input (28 variants, plus UTF-8 size boundaries, incl. deep nesting, huge number, lone surrogate, BOM, NaN, size bounds) | REJECTED; zero adapter, sink and de-dup effects | – |
| A10 local outage, exception, deadline | HOLD; sink 0; no exception text kept | D-12 |
| A11 invalid adapter output (8 modes) | HOLD/LOCAL_MALFORMED; sink 0 | D-12 |
| A12 projection tamper (7 forms) | HOLD/PROJECTION_INVALID; sink 0 | D-13 |
| A13 policy malformed, missing, disabled, stale, empty; changed before egress (4 forms) | HOLD; sink 0 | D-14, D-15 |
| A14 replay | DUPLICATE; conflict HOLD; after restart HOLD; one sink call | D-16 |
| A15 interruption and ambiguous sink | lookup-only reconciliation; no resend; idempotent | D-17, D-18 |
| A16 concurrent and re-entrant | BUSY; one effect | – |
| A17 retention, caps, cleanup, time anomaly | purge, CAPACITY, bounded memory, CLOCK_ANOMALY, temp dir removed, open effects kept | – |
| A18 sentinel scans | canary absent from all observable outputs; positive controls | D-05 |
| A19 no socket, no subprocess, determinism | guard counts 0; positive guard control; identical reruns | all demos |
| A20 documented limitations | L-1 to L-5 behave as documented | L-1 to L-5 |
| A21 scanners present | privacy scan; credential gate with default filters and, separately, with all default filters disabled, each against its own reviewed baseline | CI |

Review regressions (`TestReviewRegressions`):

- F-01: capacity on every write path, including reconciliation (D-19).
- F-02: unresolved effect across retention, restart and crash, with the same and a conflicting id (D-20).
- R-1: retention exception is minimal, capped and ended only by resolution (D-21).
- R-3: purge leaves only the exception set.
- F-03: clock below the highest observed time, with the same and a new id, non-finite values, and rollback at the gate (D-22).
- F-04: policy numbers out of range or non-finite (D-23).
- R-4: bounded test captures.
- F-05: a recreated sink is not negative evidence, across restart, retention and a conflicting id (D-24).
- F-06: a confirmed delivery stays a duplicate for a full window from resolution, before, at and after expiry and across a restart (D-21).
- NOT_SENT duplicates are reported as HOLD/SINK_NOT_SENT.

Unit tests: policy ceiling and validation, marker scanning, errors without input echo, store failure at two points, event id source checks, CLI without path options, CLI event ids not repeated across runs, label store values.
