"""Clock abstractions so that grace windows, outages and delays are testable."""

from __future__ import annotations

import time
from datetime import datetime, timezone


class Clock:
    """Wall-clock time source."""

    def now(self) -> float:
        return time.time()


class ManualClock(Clock):
    """Deterministic clock used by tests, the CLI demo and the benchmark."""

    def __init__(self, start: float | None = None):
        if start is None:
            start = datetime(2026, 12, 24, 2, 0, 0, tzinfo=timezone.utc).timestamp()
        self._t = float(start)

    def now(self) -> float:
        return self._t

    def advance(self, seconds: float) -> float:
        self._t += float(seconds)
        return self._t

    def set(self, ts: float) -> None:
        self._t = float(ts)
