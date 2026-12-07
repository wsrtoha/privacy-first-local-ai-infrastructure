"""Simulated adapters. No model, no network, no files.

FakeLocalAdapter stands in for a local model. It returns a small dict; the boundary treats that dict as
untrusted and validates it strictly. Fault modes let tests make it fail in every way the boundary must handle.

RecordingSink stands in for an external service. It keeps the most recent exact bytes it received (bounded),
a bounded set of accepted event ids for lookup(), and a call counter. It is the only outbound path in the lab.
Test captures are bounded (CAPTURE_LIMIT entries) so a long-running lab cannot grow them without limit.
"""
import secrets
from collections import OrderedDict, deque

from .model import Category, Priority

CAPTURE_LIMIT = 256          # test-visibility captures keep only the most recent entries
ACCEPTED_LIMIT = 10000       # fake sink outcome memory; older ids answer UNKNOWN to lookup


class AdapterFault(Exception):
    """Simulated local adapter failure. Carries no input content."""


class FakeLocalAdapter:
    MODES = ("ok", "outage", "exception", "slow", "bad_enum", "bad_type", "extra_field", "nested",
             "free_text", "not_dict", "canary", "missing_field")

    def __init__(self, clock):
        self.clock = clock
        self.calls = 0
        self.mode = "ok"
        self.slow_seconds = 10.0
        self.seen_texts = deque(maxlen=CAPTURE_LIMIT)   # test visibility only: last inputs the trusted adapter received

    def analyze(self, text: str):
        self.calls += 1
        self.seen_texts.append(text)
        m = self.mode
        if m == "outage":
            raise ConnectionError("local runtime unavailable")
        if m == "exception":
            raise RuntimeError("adapter crashed while reading " + text[:40])   # deliberately leaks; must be contained
        if m == "slow":
            self.clock.advance(self.slow_seconds)
        up = text.upper()
        cat = Category.MAINTENANCE if ("REPAIR" in up or "MAINTENANCE" in up) else (
            Category.REVIEW if "REVIEW" in up else Category.GENERAL)
        pri = Priority.HIGH if "URGENT" in up else (Priority.LOW if "LATER" in up else Priority.NORMAL)
        out = {"category": cat.value, "priority": pri.value}
        if m == "bad_enum":
            out["category"] = "SHIP_EVERYTHING"
        elif m == "bad_type":
            out["priority"] = 2
        elif m == "extra_field":
            out["note"] = "extra"
        elif m == "nested":
            out["category"] = {"value": "GENERAL"}
        elif m == "free_text":
            out["category"] = text[:30]
        elif m == "not_dict":
            return [cat.value, pri.value]
        elif m == "canary":
            out["category"] = "GENERAL " + text[:20]
        elif m == "missing_field":
            del out["priority"]
        return out


class SinkNotSent(Exception):
    """The sink states the message was not accepted. Safe to record as NOT_SENT."""


class SinkAmbiguous(Exception):
    """The call failed in a way that leaves acceptance unknown."""


class RecordingSink:
    """Fake external sink. Modes: ok, refuse (definitely not sent), fail_before (connection error before
    acceptance), fail_after (accepted, then the acknowledgement is lost)."""

    def __init__(self):
        self.calls = 0
        self.received = deque(maxlen=CAPTURE_LIMIT)     # test visibility: last exact bytes accepted
        self.accepted = OrderedDict()                     # event ids accepted, bounded; used by lookup()
        self.mode = "ok"
        self.lookup_mode = "answer"   # answer | unknown
        self.ever_accepted = 0        # count only
        self.history_id = "hist-" + secrets.token_hex(8)   # names this sink's outcome history; a new sink, a new id

    def send(self, event_id: str, payload: bytes):
        self.calls += 1
        if self.mode == "refuse":
            raise SinkNotSent()
        if self.mode == "fail_before":
            raise SinkAmbiguous()
        self.received.append((event_id, bytes(payload)))
        self.accepted[event_id] = True
        while len(self.accepted) > ACCEPTED_LIMIT:
            self.accepted.popitem(last=False)
        self.ever_accepted += 1
        if self.mode == "fail_after":
            raise SinkAmbiguous()
        return "ACCEPTED"

    def lookup(self, event_id: str) -> str:
        """Outcome query by event id: RECORDED, NOT_RECORDED or UNKNOWN. NOT_RECORDED is only meaningful from the
        same outcome history (history_id) that the effect was sent to; the boundary checks that."""
        if self.lookup_mode == "unknown":
            return "UNKNOWN"
        if event_id in self.accepted:
            return "RECORDED"
        if self.ever_accepted > len(self.accepted):          # this fake has forgotten ids: it cannot deny one
            return "UNKNOWN"
        return "NOT_RECORDED"
