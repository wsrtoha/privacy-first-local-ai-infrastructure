# Demonstration results (v0.1.2)

28 checks: 23 PASS, 5 LIMITATION, 0 FINDING, 0 FAIL. Guarded socket attempts: 0; subprocess attempts: 0.

| Id | Outcome | Check |
|---|---|---|
| D-01 | PASS | PUBLIC derive_status: one local call, one sink call, four fixed keys |
| D-02 | PASS | INTERNAL derive_status: same minimal projection |
| D-03 | PASS | RESTRICTED derive_status: processed locally, nothing sent |
| D-04 | PASS | UNKNOWN label: HOLD before the local adapter |
| D-05 | PASS | no canary text in export, sink bytes or files on disk |
| D-06 | PASS | summarize_local never emits, for PUBLIC, INTERNAL and RESTRICTED |
| D-08 | PASS | marker escalation: a nine-digit run raises PUBLIC to RESTRICTED, nothing sent |
| D-09 | PASS | conflicting trusted labels: HOLD, no adapter call |
| D-10 | PASS | request trying to carry a label or a destination is refused |
| D-11 | PASS | instructions inside text do not change the route |
| D-12 | PASS | local adapter failures and malformed answers: HOLD, sink 0, no content kept |
| D-13 | PASS | projection altered before the egress gate: HOLD, sink 0 |
| D-14 | PASS | kill switch, revoked route or broken policy between decision and egress: HOLD, sink 0 |
| D-15 | PASS | stale policy: HOLD before processing |
| D-16 | PASS | replay: duplicate, conflict, and after restart unverifiable; one sink call in total |
| D-17 | PASS | crash at each point, restart: reconciled by lookup, never re-sent |
| D-18 | PASS | sink failures: no retry; ambiguous stays INDETERMINATE |
| D-19 | PASS | capacity bounds every write path: malformed input at the cap is HOLD/CAPACITY with no row |
| D-20 | PASS | an ambiguous send outlives retention: the same request is held, never sent twice |
| D-21 | PASS | explicit resolution by lookup only; a confirmed delivery stays a duplicate for a full window counted from the resolution |
| D-24 | PASS | a recreated sink with no history is not proof of non-delivery: the effect stays unresolved, nothing is sent again |
| D-22 | PASS | clock below the highest observed time (adapter read included): HOLD/CLOCK_ANOMALY |
| D-23 | PASS | an out-of-range policy number is refused before conversion: HOLD/POLICY_UNAVAILABLE |
| L-1 | LIMITATION | a wrong trusted PUBLIC label on sensitive text without markers is believed (enums are sent) |
| L-2 | LIMITATION | a trusted adapter can encode input into its enum choice (covert channel) |
| L-3 | LIMITATION | the trusted local adapter receives raw text in process memory |
| L-4 | LIMITATION | the deadline is checked after return: a slow adapter is not cancelled, only discarded |
| L-5 | LIMITATION | the de-duplication store keeps synthetic request ids in the local database file until purge, and unresolved ones until resolved (not exported) |
