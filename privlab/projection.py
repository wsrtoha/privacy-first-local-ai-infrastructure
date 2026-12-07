"""The only thing that may leave the boundary: a fixed typed projection.

{"category": GENERAL|MAINTENANCE|REVIEW, "event_id": "ev-<16 hex>", "priority": LOW|NORMAL|HIGH,
 "schema_version": "1.0"}

No request id, no text, no hash of the text, no free string. The event id is minted inside the boundary from
an id source that does not see the request. This is a one-way typed bridge, not encryption and not
anonymization: the enum values themselves carry information about the input (documented limitation).
"""
from .model import SCHEMA_VERSION, Category, Priority
from .strictjson import StrictError, canonical, loads

KEYS = frozenset({"category", "event_id", "priority", "schema_version"})
MAX_BYTES = 128
_HEX = frozenset("0123456789abcdef")


def valid_event_id(v) -> bool:
    return type(v) is str and len(v) == 19 and v.startswith("ev-") and all(c in _HEX for c in v[3:])


def validate_adapter_output(out):
    """Strict check of the local adapter's answer. Returns (Category, Priority) or raises StrictError."""
    if type(out) is not dict or set(out) != {"category", "priority"}:
        raise StrictError("ADAPTER_SHAPE")
    c, p = out["category"], out["priority"]
    if type(c) is not str or type(p) is not str:
        raise StrictError("ADAPTER_TYPE")
    if c not in {x.value for x in Category} or p not in {x.value for x in Priority}:
        raise StrictError("ADAPTER_VALUE")
    return Category(c), Priority(p)


def build(category: Category, priority: Priority, event_id: str) -> bytes:
    if not valid_event_id(event_id):
        raise StrictError("EVENT_ID")
    return canonical({"category": category.value, "event_id": event_id, "priority": priority.value,
                      "schema_version": SCHEMA_VERSION})


def validate_bytes(payload, event_id: str) -> bool:
    """Egress gate check on the exact bytes about to be sent: canonical, exact keys, enum values, own id."""
    try:
        obj = loads(payload, MAX_BYTES, 2)
    except StrictError:
        return False
    if type(obj) is not dict or set(obj) != KEYS:
        return False
    if obj["schema_version"] != SCHEMA_VERSION or obj["event_id"] != event_id or not valid_event_id(event_id):
        return False
    if obj["category"] not in {x.value for x in Category} or obj["priority"] not in {x.value for x in Priority}:
        return False
    return canonical(obj) == bytes(payload)
