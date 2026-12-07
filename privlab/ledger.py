"""Content-free audit ledger (SQLite).

What is persisted, and nothing else:
  events  – minted event id, time, purpose enum, class enum, decision enum, reason enum, policy version
  effects – event id, effect state (INTENT/RECORDED/NOT_SENT/INDETERMINATE), the validated projection bytes
            (fixed enums and the event id only), policy version and digest, times, and the sink's history token
            (one lab-wide random value naming the sink instance; never derived from a request)
  seen    – the ephemeral de-duplication store: synthetic request id -> event id, decision and the time of the
            latest decision (a claim, or a lookup that confirmed delivery). Request ids are
            synthetic tokens chosen by the caller, never derived from content. This table is purged by
            retention (except the retention exception below) and is excluded from export().
  meta    – highest observed clock time (clock anomaly check)
Retention exception: a request whose effect is unresolved (INTENT or INDETERMINATE, or a claim still PENDING) keeps
its seen row (request id, event id, decision, time) and its effect row (event id, state, policy version and digest,
times) after the retention period, so the same request can never be sent again while the outcome is unknown. The
projection bytes of such an effect are cleared when it passes retention. The set is capped (Limits.max_unresolved)
and ends only by an explicit resolution (Boundary.resolve, or reconciliation at start) through a sink lookup.
No raw text, model output, exception text or hash of the input is written anywhere.
Purge deletes rows logically; it is not secure erasure (SQLite free pages, journal, OS caches may keep bytes).
"""
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT, at REAL NOT NULL,
  purpose TEXT NOT NULL, cls TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, policy_version INTEGER);
CREATE TABLE IF NOT EXISTS effects(event_id TEXT PRIMARY KEY, state TEXT NOT NULL, payload BLOB NOT NULL,
  policy_version INTEGER NOT NULL, policy_digest TEXT NOT NULL, at REAL NOT NULL, updated_at REAL NOT NULL,
  sink_history TEXT);
CREATE TABLE IF NOT EXISTS seen(request_id TEXT PRIMARY KEY, event_id TEXT, decision TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v REAL NOT NULL);
CREATE INDEX IF NOT EXISTS events_by_event ON events(event_id);
"""


class LedgerError(Exception):
    pass


class Ledger:
    def __init__(self, path: str):
        try:
            self.con = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
            self.con.execute("PRAGMA synchronous=FULL")
            self.con.executescript(SCHEMA)
        except sqlite3.Error:
            self.close()
            raise LedgerError("STORE_UNAVAILABLE") from None
        self.fail_writes = False                   # fault injection

    def close(self):
        con = getattr(self, "con", None)
        if con is not None:
            con.close()
            self.con = None

    @contextmanager
    def tx(self):
        if self.fail_writes:
            raise LedgerError("STORE_FAILURE")
        try:
            self.con.execute("BEGIN IMMEDIATE")
            yield self.con
            self.con.execute("COMMIT")
        except BaseException:
            if self.con is not None and self.con.in_transaction:
                self.con.execute("ROLLBACK")
            raise

    # ---- reads
    def last_time(self):
        r = self.con.execute("SELECT v FROM meta WHERE k='last'").fetchone()
        return r[0] if r else None

    def seen(self, request_id):
        return self.con.execute("SELECT event_id, decision FROM seen WHERE request_id=?", (request_id,)).fetchone()

    def effect(self, event_id):
        r = self.con.execute("SELECT state, payload, policy_version, policy_digest, sink_history FROM effects "
                             "WHERE event_id=?", (event_id,)).fetchone()
        return None if r is None else {"state": r[0], "payload": r[1], "policy_version": r[2], "policy_digest": r[3],
                                       "sink_history": r[4]}

    def effects(self, states=None):
        q = "SELECT event_id, state FROM effects"
        args = ()
        if states:
            q += " WHERE state IN (%s)" % ",".join("?" * len(states))
            args = tuple(states)
        return self.con.execute(q + " ORDER BY at, event_id", args).fetchall()

    UNRESOLVED_SQL = ("SELECT COUNT(*) FROM seen WHERE decision='PENDING' OR event_id IN "
                      "(SELECT event_id FROM effects WHERE state IN ('INTENT','INDETERMINATE'))")

    def unresolved(self) -> int:
        return self.con.execute(self.UNRESOLVED_SQL).fetchone()[0]

    def counts(self):
        return {t: self.con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("events", "effects", "seen")}

    def export(self):
        """Evidence export: events and effect states. The seen table (request ids) is never exported."""
        ev = self.con.execute("SELECT seq, event_id, at, purpose, cls, decision, reason, policy_version FROM events "
                              "ORDER BY seq").fetchall()
        ef = self.con.execute("SELECT event_id, state, policy_version FROM effects ORDER BY at, event_id").fetchall()
        return {"events": [list(r) for r in ev], "effects": [list(r) for r in ef]}

    def all_logical_bytes(self) -> bytes:
        """Every value in every table, for negative-control scans."""
        out = []
        for t in ("events", "effects", "seen", "meta"):
            for row in self.con.execute(f"SELECT * FROM {t}"):
                for v in row:
                    out.append(v if isinstance(v, bytes) else str(v).encode())
        return b"\n".join(out)
