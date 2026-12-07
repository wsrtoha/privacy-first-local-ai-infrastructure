"""Request contract: one bounded JSON object with exactly four keys.

{"schema_version": "1.0", "request_id": "<synthetic token>", "purpose": "summarize_local" | "derive_status",
 "text": "<at most 4096 UTF-8 bytes>"}

There is no field for a destination, provider, route, prompt template, label or override. Unknown keys are
refused, not ignored, so an attempt to add one is visible as REJECTED.
"""
from dataclasses import dataclass

from .model import SCHEMA_VERSION, Purpose
from .strictjson import StrictError, loads

MAX_REQUEST_BYTES = 8192
MAX_TEXT_BYTES = 4096
MAX_DEPTH = 2
KEYS = frozenset({"schema_version", "request_id", "purpose", "text"})
ID_MIN, ID_MAX = 8, 64
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


@dataclass(frozen=True)
class Request:
    request_id: str
    purpose: Purpose
    text: str


def valid_request_id(v) -> bool:
    """A synthetic opaque token: lower-case letters, digits and '-', 8 to 64 characters, not starting with '-'.
    Checked by length first and a character set, no regular expression."""
    return (type(v) is str and ID_MIN <= len(v) <= ID_MAX and v[0] != "-"
            and all(c in _ID_CHARS for c in v))


def parse(raw) -> Request:
    """Validate raw request bytes. Raises StrictError with a fixed code; never echoes input."""
    obj = loads(raw, MAX_REQUEST_BYTES, MAX_DEPTH)
    if type(obj) is not dict:
        raise StrictError("NOT_OBJECT")
    if set(obj) != KEYS:
        raise StrictError("KEYS")
    if type(obj["schema_version"]) is not str or obj["schema_version"] != SCHEMA_VERSION:
        raise StrictError("SCHEMA_VERSION")
    if not valid_request_id(obj["request_id"]):
        raise StrictError("REQUEST_ID")
    p = obj["purpose"]
    if type(p) is not str or p not in {x.value for x in Purpose}:
        raise StrictError("PURPOSE")
    t = obj["text"]
    if type(t) is not str:
        raise StrictError("TEXT_TYPE")
    try:
        n = len(t.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:          # lone surrogates from \ud800 escapes
        raise StrictError("TEXT_ENCODING") from None
    if n == 0 or n > MAX_TEXT_BYTES:
        raise StrictError("TEXT_SIZE")
    return Request(obj["request_id"], Purpose(p), t)
