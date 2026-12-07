"""Wires the boundary to simulated parts in a private temporary directory. Use as a context manager."""
import json
import random
import shutil
import tempfile
from pathlib import Path

from .adapters import FakeLocalAdapter, RecordingSink
from .boundary import Boundary, Limits
from .classify import LabelStore
from .clock import FakeClock
from .ledger import Ledger
from .policy import PolicySource

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def default_policy_bytes() -> bytes:
    return (FIXTURES / "policy.default.json").read_bytes()


def default_labels():
    data = json.loads((FIXTURES / "labels.json").read_text())
    return [(e["request_id"], e["label"]) for e in data["labels"]]


class Lab:
    def __init__(self, labels=None, policy=None, limits=None, seed=7, directory=None, clock=None, sink=None):
        self._own = directory is None
        self.dir = Path(directory) if directory else Path(tempfile.mkdtemp(prefix="privlab-"))
        self.clock = clock or FakeClock()
        self.adapter = FakeLocalAdapter(self.clock)
        self.sink = sink or RecordingSink()
        self.labels = LabelStore(default_labels() if labels is None else labels)
        self.policy = PolicySource(default_policy_bytes() if policy is None else policy)
        self.ledger = Ledger(str(self.dir / "ledger.sqlite"))
        self.limits = limits or Limits()
        if seed is None:
            self.mint = None                   # boundary default: a random id from the secrets module
        else:                                  # fixed seed: reproducible ids for tests and demonstrations only
            rng = random.Random(seed)
            self.mint = lambda: "ev-%016x" % rng.getrandbits(64)
        self.boundary = self.new_boundary()

    def new_boundary(self):
        """A fresh boundary over the same ledger and sink: models a process restart (memory is lost)."""
        return Boundary(self.ledger, self.policy, self.labels, self.adapter, self.sink, self.clock, self.limits,
                        self.mint)

    def restart(self):
        self.ledger.close()
        self.ledger = Ledger(str(self.dir / "ledger.sqlite"))
        self.boundary = self.new_boundary()
        return self.boundary

    def close(self):
        if self.ledger is not None:
            self.ledger.close()
            self.ledger = None
        if self._own:
            shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def request(request_id, purpose, text, **extra) -> bytes:
    obj = {"schema_version": "1.0", "request_id": request_id, "purpose": purpose, "text": text}
    obj.update(extra)
    return json.dumps(obj).encode()
