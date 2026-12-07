"""Classification: a trusted label from a separate store, then marker rules that can only raise it.

The label never comes from the request. The store is a fixture supplied by the operator of the lab; the lab
does not authenticate where its labels came from (documented limitation). Marker rules are a small, fixed
set of synthetic patterns. They raise the level when they match and never lower it; they are not a
detector of personal data or secrets in general.
"""
from .model import Cls, higher

# Synthetic markers. Matching is plain substring search on upper-cased text (no regular expressions,
# no backtracking). The INTERNAL/RESTRICTED words are fixture markers, not real data classes.
MARKERS = (
    ("SYNTH-RESTRICTED", Cls.RESTRICTED),
    ("[RESTRICTED]", Cls.RESTRICTED),
    ("SYNTH-INTERNAL", Cls.INTERNAL),
    ("[INTERNAL]", Cls.INTERNAL),
)
DIGIT_RUN = 9     # nine or more consecutive ASCII digits look like an account or record number: RESTRICTED


class LabelStore:
    """Trusted labels keyed by request id. A key with more than one distinct label is a conflict."""

    def __init__(self, entries):
        self._labels = {}
        for rid, label in entries:
            self._labels.setdefault(rid, set()).add(label)

    def lookup(self, request_id: str):
        """Returns (Cls or None, conflict: bool). Unknown strings are treated as UNKNOWN."""
        got = self._labels.get(request_id)
        if not got:
            return None, False
        if len(got) > 1:
            return None, True
        (v,) = got
        try:
            return Cls(v) if isinstance(v, str) else Cls.UNKNOWN, False
        except ValueError:
            return Cls.UNKNOWN, False


def marker_level(text: str):
    """Highest level implied by fixed markers, or None. Linear time."""
    up = text.upper()
    level = None
    for needle, cls in MARKERS:
        if needle in up:
            level = cls if level is None else higher(level, cls)
    run = 0
    for ch in text:
        if "0" <= ch <= "9":
            run += 1
            if run >= DIGIT_RUN:
                return Cls.RESTRICTED
        else:
            run = 0
    return level


def classify(label, text: str) -> Cls:
    """Final level. UNKNOWN stays UNKNOWN (HOLD) whatever the markers say; markers only raise a known level."""
    if label is None or label is Cls.UNKNOWN:
        return Cls.UNKNOWN
    m = marker_level(text)
    return label if m is None else higher(label, m)
