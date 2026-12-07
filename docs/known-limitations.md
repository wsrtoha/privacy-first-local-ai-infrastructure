# Known limitations

Each is either demonstrated as a LIMITATION check in `demo/run_demos.py` or stated as out of scope.

1. **L-1 Labels are trusted, not authenticated.** The label store is a fixture. A wrong PUBLIC label on sensitive text without a marker is believed, and the enums are sent (demonstrated). Marker rules are a small synthetic set, not a detector of personal data or secrets.
2. **L-2 Enum covert channel.** The projection is typed, but the choice among valid enum values carries information about the input. A dishonest trusted adapter could encode input bits in it (demonstrated). Timing is another channel. This is a one-way bridge, not anonymization or encryption.
3. **L-3 Raw text in process memory.** The trusted local adapter receives the raw text (demonstrated); it exists in process memory and in test fixtures. Nothing here protects it from a compromised host or debugger.
4. **L-4 No real cancellation.** The local deadline is checked after the adapter returns; a slow adapter is not interrupted, only its answer is discarded (demonstrated).
5. **L-5 De-duplication store and retention exception.** Synthetic request ids are kept in the local SQLite file (seen table) for the retention window. A request with an unresolved effect keeps its seen and effect rows (no projection bytes) after that window, until a lookup resolves it. This set is capped (`max_unresolved`, fail closed at the cap) and has no silent expiry (see docs/architecture.md, "Retention exception"). Request ids are never exported (demonstrated), but they are on disk until purged or resolved.
6. **L-6 Purge is logical deletion.** Rows are deleted; SQLite free pages, journals and OS caches may still hold bytes. No secure erasure.
7. **No exactly-once.** INTENT is committed before the send and settled by lookup after a crash. An ambiguous send stays INDETERMINATE for an operator. A crash between the egress gate and the sink call cannot change the policy decision already made.
8. **Single process per ledger.** The lock is in-process. Two processes on one ledger file are not supported.
9. **Python-level guards.** Socket and subprocess guards are tripwires inside the interpreter, not OS controls.
10. **Fixed clock in tests.** No wall-clock, latency or throughput claim is made.
11. **Bounded fakes and test captures.** The fake adapter's input capture and the fake sink's byte capture keep only the latest 256 entries. The fake sink remembers the last 10,000 accepted event ids for lookup. Once it has forgotten any, it answers UNKNOWN instead of NOT_RECORDED. An old effect then stays unresolved rather than being wrongly settled.
12. **Trusted outcome lookup.** Settlement trusts the sink's lookup answer for its own history. The fake sink's history token is the lab's stand-in for authoritative provenance; a real sink would need its own durable, authenticated outcome record. A NOT_RECORDED answer from a different history is ignored (treated as UNKNOWN).
13. **Credential scanning scope.** The credential gate runs detect-secrets 1.5.0 twice: with its default filters, and with all twelve default filters disabled against a separate reviewed baseline. It checks only what detect-secrets detects; it is not a comprehensive secret scan.
14. **Test seam.** `Boundary.before_gate` exists so tests can tamper with the projection before the gate; it is `None` in normal use.
