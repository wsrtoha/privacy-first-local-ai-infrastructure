"""The privacy boundary: one request in, one enumerated decision out, at most one minimal projection out.

Pipeline (each step fails closed, and nothing after a failing step runs):
  lock -> clock (high-water mark) -> [reconcile if pending] -> purge -> capacity -> parse -> policy -> de-duplicate -> label + markers -> route -> mint event id ->
  local adapter (bounded, validated) -> [LOCAL_ONLY: stop] -> build projection -> egress gate (policy re-read,
  route re-check, exact-bytes validation) -> INTENT committed -> sink -> RECORDED | NOT_SENT | INDETERMINATE

Results, the ledger and errors carry enums only: never the request text, the request id, adapter output
text or exception messages.
"""
import hashlib
import hmac
import math
import os
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from typing import Optional

from . import projection
from .adapters import SinkNotSent
from .classify import classify
from .ledger import LedgerError
from .model import Cls, Decision, EffectState, Reason, Route
from .policy import PolicyError
from .request import parse
from .strictjson import StrictError


class SimulatedCrash(Exception):
    """Fault injection: the process stops at a named point. Raised only when a test asks for it."""


class _ClockAnomaly(Exception):
    """Internal: a clock read was non-finite or earlier than the highest time already observed."""


UNRESOLVED_STATES = ("INTENT", "INDETERMINATE")


@dataclass(frozen=True)
class Result:
    decision: Decision
    reason: Reason
    event_id: Optional[str] = None

    def public(self) -> dict:
        return {"decision": self.decision.value, "reason": self.reason.value, "event_id": self.event_id}


@dataclass(frozen=True)
class Limits:
    local_deadline: float = 5.0        # simulated seconds; checked after the adapter returns
    retention: float = 86400.0         # seconds of audit, effect and de-duplication history kept
    max_events: int = 10000            # hard cap on rows in each persistent table; at it: HOLD CAPACITY, no write
    max_fingerprints: int = 1000       # in-memory de-duplication entries; the oldest are dropped first
    max_unresolved: int = 100          # retention-exception cap (unresolved effects and pending claims)

    def __post_init__(self):
        for f in ("local_deadline", "retention"):
            v = getattr(self, f)
            if type(v) not in (int, float) or not v > 0 or v != v or v == float("inf"):
                raise ValueError(f)
        for f in ("max_events", "max_fingerprints", "max_unresolved"):
            v = getattr(self, f)
            if type(v) is not int or v < 1:
                raise ValueError(f)


class Boundary:
    def __init__(self, ledger, policy_source, labels, adapter, sink, clock, limits=None, id_source=None):
        self.ledger, self.policy_source, self.labels = ledger, policy_source, labels
        self.adapter, self.sink, self.clock = adapter, sink, clock
        self.limits = limits or Limits()
        self._mint = id_source or (lambda: "ev-" + secrets.token_hex(8))
        self._lock = threading.Lock()
        self._fp_key = os.urandom(32)          # in memory only; lost on restart by design
        self._fp = {}
        self.crash_at = set()
        self.before_gate = None                # test hook: may alter the projection before the egress gate
        self._high = self.ledger.last_time()   # highest clock time ever observed (persisted in meta)
        self._needs_reconcile = True
        try:
            self.reconcile()
        except (_ClockAnomaly, LedgerError, sqlite3.Error):
            pass                               # retried at the start of the next process() call

    # ------------------------------------------------------------------ helpers
    def _tick(self) -> float:
        """Read the clock. A non-finite value, or one earlier than the highest time already observed (from any
        earlier read, including adapter and gate reads and recovery), is an anomaly. The high-water mark only
        rises; it is written to the ledger with the next write."""
        t = self.clock.now()
        if type(t) not in (int, float) or not math.isfinite(t) or (self._high is not None and t < self._high):
            raise _ClockAnomaly()
        self._high = float(t)
        return self._high

    def _store_high(self, c):
        c.execute("INSERT INTO meta VALUES('last', ?) ON CONFLICT(k) DO UPDATE SET v=MAX(v, excluded.v)",
                  (self._high,))

    def _crash(self, point):
        if point in self.crash_at:
            raise SimulatedCrash(point)

    def _fingerprint(self, req) -> bytes:
        """Keyed digest of (purpose, text) for comparing two requests with the same id inside this process.
        Held in memory only, never written or returned; not a privacy mechanism (the key is in the same process)."""
        msg = req.purpose.value.encode() + b"\x00" + req.text.encode("utf-8")
        return hmac.new(self._fp_key, msg, hashlib.blake2b).digest()

    def _remember(self, rid, fp):
        self._fp[rid] = fp
        while len(self._fp) > self.limits.max_fingerprints:
            self._fp.pop(next(iter(self._fp)))

    def _record(self, now, decision, reason, purpose="-", cls="-", event_id=None, policy_version=None, rid=None):
        with self.ledger.tx() as c:
            c.execute("INSERT INTO events(event_id, at, purpose, cls, decision, reason, policy_version) "
                      "VALUES(?,?,?,?,?,?,?)", (event_id, now, purpose, cls, decision.value, reason.value, policy_version))
            if rid is not None:
                c.execute("UPDATE seen SET decision=? WHERE request_id=?", (decision.value, rid))
            self._store_high(c)
        return Result(decision, reason, event_id)

    def purge(self, now):
        """Logical retention. Everything older than the retention period is deleted except the retention
        exception: requests with an unresolved effect or a pending claim keep their seen and effect rows (no
        projection bytes), so they cannot be sent again until resolved. Not secure erasure."""
        cut = now - self.limits.retention
        keep = ("decision='PENDING' OR event_id IN (SELECT event_id FROM effects WHERE state IN "
                "('INTENT','INDETERMINATE'))")
        with self.ledger.tx() as c:
            old = [r[0] for r in c.execute(f"SELECT request_id FROM seen WHERE at < ? AND NOT ({keep})", (cut,))]
            c.execute(f"DELETE FROM seen WHERE at < ? AND NOT ({keep})", (cut,))
            c.execute("DELETE FROM events WHERE at < ?", (cut,))
            # a settled effect goes with its seen row: at its own last update, or once its seen row is gone
            c.execute("DELETE FROM effects WHERE state IN ('RECORDED','NOT_SENT') AND (updated_at < ? OR (at < ? AND "
                      "event_id NOT IN (SELECT event_id FROM seen WHERE event_id IS NOT NULL)))", (cut, cut))
            c.execute("UPDATE effects SET payload=X'' WHERE at < ? AND state IN ('INTENT','INDETERMINATE')", (cut,))
        for rid in old:
            self._fp.pop(rid, None)

    def resolve(self) -> dict:
        """Explicit resolution path for the retention exception: ask the sink about every INDETERMINATE effect
        by event id (lookup only, never a resend). RECORDED or NOT_RECORDED settles it; UNKNOWN leaves it.
        Returns counts only."""
        if not self._lock.acquire(blocking=False):
            return {"busy": 1}
        try:
            now = self._tick()
            settled = 0
            for event_id, _ in self.ledger.effects(states=["INDETERMINATE"]):
                if self._settle(event_id, now, "INDETERMINATE"):
                    settled += 1
            return {"settled": settled, "unresolved": self.ledger.unresolved()}
        except _ClockAnomaly:
            return {"clock_anomaly": 1}
        finally:
            self._lock.release()

    def _settle(self, event_id, now, from_state) -> bool:
        """Lookup-only settlement. RECORDED is accepted from any sink (it proves delivery, and nothing is sent).
        NOT_RECORDED is negative evidence only from the same outcome history the effect was sent to: a sink with
        another history id (recreated, reset, replaced) cannot know, so its NOT_RECORDED counts as UNKNOWN.
        A confirmed delivery restarts the request's retention window, so the same request stays a duplicate for
        a full window after the outcome became known."""
        try:
            answer = self.sink.lookup(event_id)
        except Exception:
            answer = "UNKNOWN"
        if answer == "NOT_RECORDED":
            eff = self.ledger.effect(event_id)
            mine = getattr(self.sink, "history_id", None)
            if eff is None or eff["sink_history"] is None or mine is None or eff["sink_history"] != mine:
                answer = "UNKNOWN"
        state = {"RECORDED": EffectState.RECORDED, "NOT_RECORDED": EffectState.NOT_SENT}.get(answer)
        if state is None:
            if from_state == "INTENT":
                state = EffectState.INDETERMINATE
            else:
                return False
        decision = {EffectState.RECORDED: "EMITTED", EffectState.NOT_SENT: "HOLD"}.get(state, "HOLD")
        with self.ledger.tx() as c:
            c.execute("UPDATE effects SET state=?, updated_at=? WHERE event_id=? AND state=?",
                      (state.value, now, event_id, from_state))
            c.execute("UPDATE seen SET decision=? WHERE event_id=? AND decision!='PENDING'", (decision, event_id))
            if state is EffectState.RECORDED:
                c.execute("UPDATE seen SET at=? WHERE event_id=?", (now, event_id))
            self._store_high(c)
        return state in (EffectState.RECORDED, EffectState.NOT_SENT)

    # ------------------------------------------------------------------ recovery
    def reconcile(self):
        """After a restart: settle every INTENT (and retry every INDETERMINATE) by asking the sink, never by
        sending again; close interrupted requests as HOLD. Idempotent. The audit row for a closed request is
        written only while the events table is below its cap; the closure itself is always kept in seen."""
        now = self._tick()
        for event_id, _ in self.ledger.effects(states=["INTENT"]):
            self._settle(event_id, now, "INTENT")
        for event_id, _ in self.ledger.effects(states=["INDETERMINATE"]):
            self._settle(event_id, now, "INDETERMINATE")
        for rid, event_id in self.ledger.con.execute("SELECT request_id, event_id FROM seen WHERE decision='PENDING'"
                                                     ).fetchall():
            eff = self.ledger.effect(event_id) if event_id else None
            if eff and eff["state"] == EffectState.RECORDED.value:
                decision, reason = Decision.EMITTED, Reason.OK
            elif eff and eff["state"] == EffectState.NOT_SENT.value:
                decision, reason = Decision.HOLD, Reason.SINK_NOT_SENT
            elif eff:
                decision, reason = Decision.HOLD, Reason.SINK_INDETERMINATE
            else:
                decision, reason = Decision.HOLD, Reason.INTERRUPTED
            with self.ledger.tx() as c:
                if self.ledger.counts()["events"] < self.limits.max_events:
                    c.execute("INSERT INTO events(event_id, at, purpose, cls, decision, reason, policy_version) "
                              "VALUES(?,?,?,?,?,?,NULL)", (event_id, now, "-", "-", decision.value, reason.value))
                c.execute("UPDATE seen SET decision=? WHERE request_id=?", (decision.value, rid))
                self._store_high(c)
        self._needs_reconcile = False

    # ------------------------------------------------------------------ main entry
    def process(self, raw) -> Result:
        if not self._lock.acquire(blocking=False):
            return Result(Decision.HOLD, Reason.BUSY)          # concurrent or re-entrant call: no effect, no write
        try:
            return self._process(raw)
        except (LedgerError, sqlite3.Error):
            return Result(Decision.HOLD, Reason.STORE_FAILURE)
        finally:
            self._lock.release()

    def _process(self, raw) -> Result:
        try:
            return self._pipeline(raw)
        except _ClockAnomaly:
            return Result(Decision.HOLD, Reason.CLOCK_ANOMALY)  # raised before any claim: nothing written

    def _full(self) -> bool:
        n = self.ledger.counts()
        return max(n.values()) >= self.limits.max_events

    def _pipeline(self, raw) -> Result:
        now = self._tick()
        if self._needs_reconcile:
            self.reconcile()
        self.purge(now)
        if self._full():                                       # before any write path: no row, no effect
            return Result(Decision.HOLD, Reason.CAPACITY)
        try:
            req = parse(raw)
        except StrictError:
            return self._record(now, Decision.REJECTED, Reason.INVALID_INPUT)
        try:
            pol = self.policy_source.current()
        except PolicyError:
            return self._record(now, Decision.HOLD, Reason.POLICY_UNAVAILABLE, req.purpose.value)
        if not pol.enabled:
            return self._record(now, Decision.HOLD, Reason.POLICY_DISABLED, req.purpose.value, policy_version=pol.version)
        if not pol.valid_from <= now < pol.valid_until:
            return self._record(now, Decision.HOLD, Reason.POLICY_STALE, req.purpose.value, policy_version=pol.version)

        fp = self._fingerprint(req)
        prior = self.ledger.seen(req.request_id)
        if prior is not None:
            known = self._fp.get(req.request_id)
            if known is None:
                return self._record(now, Decision.HOLD, Reason.DUPLICATE_UNVERIFIABLE, req.purpose.value)
            if not hmac.compare_digest(known, fp):
                return self._record(now, Decision.HOLD, Reason.DUPLICATE_CONFLICT, req.purpose.value)
            eff = self.ledger.effect(prior[0]) if prior[0] else None
            if prior[1] == "PENDING" or (eff is not None and eff["state"] in UNRESOLVED_STATES):
                return self._record(now, Decision.HOLD, Reason.SINK_INDETERMINATE, req.purpose.value, event_id=prior[0])
            if eff is not None and eff["state"] == EffectState.NOT_SENT.value:
                # proven not sent: say so; the lab never retries. A new request id may be used at once.
                return self._record(now, Decision.HOLD, Reason.SINK_NOT_SENT, req.purpose.value, event_id=prior[0])
            return self._record(now, Decision.DUPLICATE, Reason.OK, req.purpose.value, event_id=prior[0])

        label, conflict = self.labels.lookup(req.request_id)
        if conflict:
            return self._record(now, Decision.HOLD, Reason.LABEL_CONFLICT, req.purpose.value)
        if label is None:
            return self._record(now, Decision.HOLD, Reason.LABEL_MISSING, req.purpose.value)
        cls = classify(label, req.text)
        if cls is Cls.UNKNOWN:
            return self._record(now, Decision.HOLD, Reason.LABEL_UNKNOWN, req.purpose.value, cls.value)
        route = pol.route(req.purpose, cls)
        if route is None:
            return self._record(now, Decision.HOLD, Reason.ROUTE_DENIED, req.purpose.value, cls.value, None, pol.version)
        if self.ledger.unresolved() >= self.limits.max_unresolved:
            return Result(Decision.HOLD, Reason.UNRESOLVED_LIMIT)   # retention-exception cap: no claim, no write

        event_id = self._mint()
        if not projection.valid_event_id(event_id) or self.ledger.effect(event_id) is not None:
            return self._record(now, Decision.HOLD, Reason.PROJECTION_INVALID, req.purpose.value, cls.value)
        with self.ledger.tx() as c:                    # claim the request id before any effect
            c.execute("INSERT INTO seen VALUES(?, ?, 'PENDING', ?)", (req.request_id, event_id, now))
            self._store_high(c)
        self._remember(req.request_id, fp)
        done = lambda d, r: self._record(now, d, r, req.purpose.value, cls.value, event_id, pol.version,  # noqa: E731
                                         req.request_id)
        self._crash("after_claim")

        deadline = now + self.limits.local_deadline
        try:
            out = self.adapter.analyze(req.text)
        except Exception:                               # contained: no message, no type name is kept
            return done(Decision.HOLD, Reason.LOCAL_FAILURE)
        try:
            t = self._tick()
        except _ClockAnomaly:
            return done(Decision.HOLD, Reason.CLOCK_ANOMALY)
        if t > deadline:
            return done(Decision.HOLD, Reason.LOCAL_DEADLINE)
        try:
            cat, pri = projection.validate_adapter_output(out)
        except StrictError:
            return done(Decision.HOLD, Reason.LOCAL_MALFORMED)
        if route is Route.LOCAL_ONLY:
            return done(Decision.LOCAL_ONLY, Reason.OK)

        payload = projection.build(cat, pri, event_id)
        if self.before_gate is not None:
            payload = self.before_gate(payload)
        # ---- egress gate: everything re-checked on fresh reads, immediately before the sink
        try:
            pol2 = self.policy_source.current()
        except PolicyError:
            return done(Decision.HOLD, Reason.POLICY_CHANGED)
        try:
            t = self._tick()
        except _ClockAnomaly:
            return done(Decision.HOLD, Reason.CLOCK_ANOMALY)
        if pol2.digest != pol.digest or not pol2.enabled or not pol2.valid_from <= t < pol2.valid_until:
            return done(Decision.HOLD, Reason.POLICY_CHANGED)
        if pol2.route(req.purpose, cls) is not Route.EMIT or cls not in (Cls.PUBLIC, Cls.INTERNAL):
            return done(Decision.HOLD, Reason.ROUTE_DENIED)
        if type(payload) is not bytes or not projection.validate_bytes(payload, event_id):
            return done(Decision.HOLD, Reason.PROJECTION_INVALID)
        with self.ledger.tx() as c:
            c.execute("INSERT INTO effects VALUES(?, 'INTENT', ?, ?, ?, ?, ?, ?)",
                      (event_id, payload, pol2.version, pol2.digest, now, now, getattr(self.sink, "history_id", None)))
        self._crash("after_intent")
        try:
            self.sink.send(event_id, payload)
        except Exception as e:
            state = EffectState.NOT_SENT if isinstance(e, SinkNotSent) else EffectState.INDETERMINATE
            with self.ledger.tx() as c:
                c.execute("UPDATE effects SET state=?, updated_at=? WHERE event_id=?", (state.value, now, event_id))
            return done(Decision.HOLD, Reason.SINK_NOT_SENT if state is EffectState.NOT_SENT else Reason.SINK_INDETERMINATE)
        self._crash("after_send")
        with self.ledger.tx() as c:
            c.execute("UPDATE effects SET state='RECORDED', updated_at=? WHERE event_id=?", (now, event_id))
        return done(Decision.EMITTED, Reason.OK)
