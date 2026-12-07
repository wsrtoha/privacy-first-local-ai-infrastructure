"""Strict, bounded JSON reading. Errors carry a fixed code only, never input text."""
import json


class StrictError(ValueError):
    """Raised with a fixed code. The message never contains any part of the input."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise StrictError("DUPLICATE_KEY")
        out[k] = v
    return out


def _no_constant(_name):
    raise StrictError("NONFINITE_NUMBER")


def _depth_ok(obj, limit: int) -> bool:
    stack = [(obj, 1)]
    while stack:
        cur, d = stack.pop()
        if d > limit:
            return False
        if isinstance(cur, dict):
            stack.extend((v, d + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, d + 1) for v in cur)
    return True


def loads(raw, max_bytes: int, max_depth: int):
    """Parse bytes as one JSON value under fixed limits.

    Refuses: non-bytes, oversize input, invalid UTF-8, a byte-order mark, duplicate keys, NaN/Infinity,
    nesting deeper than max_depth. The size check happens before decoding, so a huge input costs nothing.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise StrictError("NOT_BYTES")
    if len(raw) == 0 or len(raw) > max_bytes:
        raise StrictError("SIZE")
    try:
        text = bytes(raw).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise StrictError("INVALID_UTF8") from None
    if text.startswith("﻿"):
        raise StrictError("BOM")
    try:
        obj = json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_constant)
    except StrictError:
        raise
    except (ValueError, RecursionError):
        raise StrictError("SYNTAX") from None
    if not _depth_ok(obj, max_depth):
        raise StrictError("DEPTH")
    return obj


def canonical(obj) -> bytes:
    """Canonical serialization: sorted keys, no spaces, ASCII only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
