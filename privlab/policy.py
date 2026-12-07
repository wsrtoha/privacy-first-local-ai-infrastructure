"""Egress policy: an immutable, validated snapshot. Default deny.

The built-in ceiling below is the most a policy may ever allow. A policy file can only remove permissions:
it lists routes, and any route above the ceiling is refused at load. RESTRICTED and UNKNOWN can never be
routed out, and summarize_local can never emit, whatever the file says.
"""
import hashlib
import math
from dataclasses import dataclass

from .model import Cls, Purpose, Route
from .strictjson import StrictError, canonical, loads

CEILING = {
    (Purpose.SUMMARIZE_LOCAL, Cls.PUBLIC): Route.LOCAL_ONLY,
    (Purpose.SUMMARIZE_LOCAL, Cls.INTERNAL): Route.LOCAL_ONLY,
    (Purpose.SUMMARIZE_LOCAL, Cls.RESTRICTED): Route.LOCAL_ONLY,
    (Purpose.DERIVE_STATUS, Cls.PUBLIC): Route.EMIT,
    (Purpose.DERIVE_STATUS, Cls.INTERNAL): Route.EMIT,
    (Purpose.DERIVE_STATUS, Cls.RESTRICTED): Route.LOCAL_ONLY,
}
MAX_POLICY_BYTES = 4096
POLICY_KEYS = frozenset({"policy_version", "enabled", "valid_from", "valid_until", "routes"})
ROUTE_KEYS = frozenset({"purpose", "class", "route"})


class PolicyError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Policy:
    version: int
    enabled: bool
    valid_from: float
    valid_until: float
    routes: tuple          # sorted ((purpose, cls, route), ...)
    digest: str            # sha256 of the canonical content

    def route(self, purpose: Purpose, cls: Cls):
        for p, c, r in self.routes:
            if p is purpose and c is cls:
                return r
        return None        # default deny


TIME_MIN, TIME_MAX = 0, 2**53          # validity bounds: finite, non-negative, exactly representable as float


def _num(v):
    """A validity bound: int or float, finite, inside [TIME_MIN, TIME_MAX]. Checked before any conversion, so an
    oversized integer (for example 10**400) is refused instead of overflowing in float()."""
    if type(v) is int:
        return TIME_MIN <= v <= TIME_MAX
    return type(v) is float and math.isfinite(v) and TIME_MIN <= v <= TIME_MAX


def parse_policy(raw) -> Policy:
    try:
        obj = loads(raw, MAX_POLICY_BYTES, 4)
    except StrictError as e:
        raise PolicyError("POLICY_" + e.code) from None
    if type(obj) is not dict or set(obj) != POLICY_KEYS:
        raise PolicyError("POLICY_KEYS")
    v, en, vf, vu, routes = (obj[k] for k in ("policy_version", "enabled", "valid_from", "valid_until", "routes"))
    if type(v) is not int or not 1 <= v <= 10**6:
        raise PolicyError("POLICY_VERSION")
    if type(en) is not bool:
        raise PolicyError("POLICY_ENABLED")
    if not (_num(vf) and _num(vu)) or not vf < vu:
        raise PolicyError("POLICY_VALIDITY")
    if type(routes) is not list or len(routes) > len(CEILING):
        raise PolicyError("POLICY_ROUTES")
    seen, out = set(), []
    for r in routes:
        if type(r) is not dict or set(r) != ROUTE_KEYS or not all(type(r[k]) is str for k in ROUTE_KEYS):
            raise PolicyError("POLICY_ROUTE_SHAPE")
        try:
            p, c, rt = Purpose(r["purpose"]), Cls(r["class"]), Route(r["route"])
        except ValueError:
            raise PolicyError("POLICY_ROUTE_VALUE") from None
        if (p, c) in seen:
            raise PolicyError("POLICY_ROUTE_DUPLICATE")
        seen.add((p, c))
        ceiling = CEILING.get((p, c))
        if ceiling is None:                                   # UNKNOWN or any unlisted pair
            raise PolicyError("POLICY_ABOVE_CEILING")
        if rt is Route.EMIT and ceiling is not Route.EMIT:
            raise PolicyError("POLICY_ABOVE_CEILING")
        out.append((p, c, rt))
    out.sort(key=lambda x: (x[0].value, x[1].value))
    digest = hashlib.sha256(canonical(obj)).hexdigest()
    return Policy(v, en, float(vf), float(vu), tuple(out), digest)


class PolicySource:
    """Holds the current policy bytes. current() re-parses every time, so a change between two reads is seen."""

    def __init__(self, raw):
        self.raw = raw

    def current(self) -> Policy:
        if self.raw is None:
            raise PolicyError("POLICY_MISSING")
        try:
            return parse_policy(self.raw)
        except PolicyError:
            raise
        except Exception:                      # any unexpected parse failure is contained, without its message
            raise PolicyError("POLICY_INVALID") from None
