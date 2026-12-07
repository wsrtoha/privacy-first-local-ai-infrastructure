# Review history

## v0.1.2 – rework after review of v0.1.1

The second AI provider and the privacy reviewer each reproduced defects on the exact v0.1.1 archive. Both were reproduced again by the author on v0.1.1 before the fix.

- **F-05 (high) lost sink history read as non-delivery.** After an ambiguous send, the sink was replaced with a fresh one and the boundary restarted. Reconciliation then settled the effect as NOT_SENT, because the new sink had never seen it, and the request was sent again. NOT_RECORDED is now accepted only from the same sink history the effect was sent to (a history token stored with the effect). Any other answer of that kind counts as UNKNOWN, and the effect stays unresolved. Regressions `test_F05_*`; D-24.
- **F-06 (medium; also the privacy reviewer's F-R1-1) resend right after resolution.** Retention was measured from the original claim. An old exception resolved as RECORDED was therefore purged at the next request, and the same request was sent again. A confirmed delivery now moves the request's seen time to the resolution, and settled effects are purged together with their seen row. The request stays a duplicate for a full window from the resolution. A duplicate of a proven NOT_SENT effect is now answered HOLD/SINK_NOT_SENT instead of DUPLICATE/OK. Regressions `test_F06_*` cover the window before, at and after expiry, and a restart. D-21 updated.

Documentation: the retention exception now lists its exact fields, including the event id, policy version and digest, and the sink history token. The policy-failure path is described as one enum-only audit event with no claim, no effect and no request content. The trusted-lookup assumption is a stated limitation.

## v0.1.1 – rework after review of v0.1.0

A second AI provider reproduced four defects on the exact v0.1.0 archive. The author reproduced each one again on v0.1.0 before the fix. Each now has a demonstration check and a regression test that fails on v0.1.0 and passes on the fix (`TestReviewRegressions`, 11 tests).

- **F-01 (high) capacity bypass.** The event cap was checked only after routing, so invalid, duplicate, policy-failure and label-denial paths wrote rows past it. Five malformed inputs with a cap of 2 left 5 rows. The cap now applies to every persistent table before parsing, and reconciliation adds an audit row only below the cap. D-19.
- **F-02 (high) resend after retention.** An ambiguous send (INDETERMINATE) lost its de-duplication binding at retention purge, and the same request was then sent again. Purge now keeps a minimal, capped retention exception for unresolved effects. A duplicate of an unresolved request is HOLD/SINK_INDETERMINATE. The exception ends only through lookup-only resolution. D-20, D-21.
- **F-03 (medium) clock regression.** Only the start time was stored, so a clock set back below a later adapter read was accepted. The highest observed time from every read is now kept and persisted; non-finite times are refused. D-22.
- **F-04 (medium) policy number overflow.** `valid_until = 10**400` raised OverflowError instead of a HOLD. Validity bounds are checked as numbers in [0, 2**53] before conversion, and any unexpected policy parse error is contained as HOLD/POLICY_UNAVAILABLE. D-23.

Two smaller points from the review were also fixed. Test captures of the fakes are now bounded. The credential gate's description said "unfiltered" while it used detect-secrets' default filters. It is now labeled correctly. A separate run with all twelve default filters disabled is compared with its own reviewed baseline of seven entries, each with a fixed reason code. Its positive controls sit in an ordinary and an extensionless file.

Author-found during the rework: a one-line version bump rewrote the package's `__init__.py` as an empty file. The next run caught the import failure, and the file was restored from the archive before the bump.

## v0.1.0 – first candidate

Built from engineering specification v1.0 (repository 05). Author-found issues during the build, fixed before the first delivery:

- The audit table first declared the event id unique, so a DUPLICATE result for an earlier event could not be recorded and the store error escaped as an exception. The event id is now indexed, not unique, and any SQLite error during a request is contained as HOLD/STORE_FAILURE.
- The projection check first used a nesting limit that refused every valid projection, so every PUBLIC request was held. Caught by the first smoke run; limit corrected and covered by A01.
- Leak checks first treated the ephemeral de-duplication table as exported evidence. They now separate exported evidence (must never contain request ids) from local files (may contain synthetic request ids until purge, documented as L-5).
- The architecture diagram was first drawn left-to-right and was unreadable at README width; it is now top-down.
- The CLI first used the fixed demonstration seed, so every run minted the same event id. The CLI now uses random ids; the fixed seed is kept for tests and demonstrations only. Regression: `test_cli_event_ids_are_not_repeated_across_runs`.
