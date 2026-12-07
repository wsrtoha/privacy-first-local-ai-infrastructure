"""Closed vocabularies of the lab. Everything that crosses a boundary or is persisted is one of these."""
from enum import Enum

SCHEMA_VERSION = "1.0"


class Cls(str, Enum):
    """Classification lattice. UNKNOWN is not a level: it always means HOLD."""
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    RESTRICTED = "RESTRICTED"
    UNKNOWN = "UNKNOWN"


RANK = {Cls.PUBLIC: 0, Cls.INTERNAL: 1, Cls.RESTRICTED: 2}


def higher(a: Cls, b: Cls) -> Cls:
    """The more restrictive of two known levels. Never returns a lower level than either input."""
    return a if RANK[a] >= RANK[b] else b


class Purpose(str, Enum):
    SUMMARIZE_LOCAL = "summarize_local"
    DERIVE_STATUS = "derive_status"


class Category(str, Enum):
    GENERAL = "GENERAL"
    MAINTENANCE = "MAINTENANCE"
    REVIEW = "REVIEW"


class Priority(str, Enum):
    LOW = "LOW"
    NORMAL = "NORMAL"
    HIGH = "HIGH"


class Route(str, Enum):
    LOCAL_ONLY = "LOCAL_ONLY"
    EMIT = "EMIT"


class Decision(str, Enum):
    EMITTED = "EMITTED"            # local processing done and the minimal projection reached the sink
    LOCAL_ONLY = "LOCAL_ONLY"      # local processing done, nothing left the boundary
    DUPLICATE = "DUPLICATE"        # same request seen before with the same content; no new effect
    HOLD = "HOLD"                  # stopped safely; no outbound effect from this call
    REJECTED = "REJECTED"          # input refused before any processing


class Reason(str, Enum):
    OK = "OK"
    INVALID_INPUT = "INVALID_INPUT"
    LABEL_MISSING = "LABEL_MISSING"
    LABEL_CONFLICT = "LABEL_CONFLICT"
    LABEL_UNKNOWN = "LABEL_UNKNOWN"
    POLICY_UNAVAILABLE = "POLICY_UNAVAILABLE"
    POLICY_DISABLED = "POLICY_DISABLED"
    POLICY_STALE = "POLICY_STALE"
    POLICY_CHANGED = "POLICY_CHANGED"
    ROUTE_DENIED = "ROUTE_DENIED"
    LOCAL_FAILURE = "LOCAL_FAILURE"
    LOCAL_DEADLINE = "LOCAL_DEADLINE"
    LOCAL_MALFORMED = "LOCAL_MALFORMED"
    PROJECTION_INVALID = "PROJECTION_INVALID"
    SINK_NOT_SENT = "SINK_NOT_SENT"
    SINK_INDETERMINATE = "SINK_INDETERMINATE"
    DUPLICATE_CONFLICT = "DUPLICATE_CONFLICT"
    DUPLICATE_UNVERIFIABLE = "DUPLICATE_UNVERIFIABLE"
    BUSY = "BUSY"
    CLOCK_ANOMALY = "CLOCK_ANOMALY"
    CAPACITY = "CAPACITY"
    UNRESOLVED_LIMIT = "UNRESOLVED_LIMIT"
    STORE_FAILURE = "STORE_FAILURE"
    INTERRUPTED = "INTERRUPTED"


class EffectState(str, Enum):
    """Outbound effect of one event. INTENT is committed before the sink is called."""
    INTENT = "INTENT"
    RECORDED = "RECORDED"
    NOT_SENT = "NOT_SENT"
    INDETERMINATE = "INDETERMINATE"
