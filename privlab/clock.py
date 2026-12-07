"""Injectable fake clock. All time in the lab comes from here; there are no wall-clock measurements."""
import math


class ClockError(ValueError):
    pass


class FakeClock:
    def __init__(self, start: float = 1_000_000.0):
        self._t = float(start)

    def now(self) -> float:
        return self._t

    def advance(self, seconds: float):
        if not (isinstance(seconds, (int, float)) and math.isfinite(seconds) and seconds >= 0):
            raise ClockError("bad advance")
        self._t += float(seconds)

    def set(self, t: float):
        """Test hook: may move time backwards to exercise anomaly handling."""
        self._t = float(t)
