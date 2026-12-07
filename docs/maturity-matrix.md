# Maturity matrix

| Capability | Status here | Not established |
|---|---|---|
| Strict bounded request parsing | TESTED (synthetic) | fuzzing at scale |
| Trusted label + monotonic marker escalation | TESTED (synthetic fixtures) | label provenance, real classifier accuracy |
| Default-deny policy with ceiling, digest re-check at egress | TESTED | multi-process or distributed authorization |
| Typed minimal projection, exact-bytes egress gate | TESTED | protection against covert channels in enum choice |
| Content-free audit ledger | TESTED (canary scans with positive controls) | secure erasure, encrypted storage |
| De-duplication, INTENT/RECORDED/INDETERMINATE, lookup-only reconciliation | TESTED (injected crashes) | exactly-once delivery, power-loss testing |
| Concurrency | TESTED (non-blocking lock, BUSY) | multi-process access to one ledger |
| Local model inference | NOT IMPLEMENTED (fake adapter) | model quality, throughput, latency |
| External provider | NOT IMPLEMENTED (recording fake) | any real provider integration |
| Network isolation | Python-level guard only | OS or network enforcement |
| Privacy review | author-side scans; independent review requested | certification of any kind |
