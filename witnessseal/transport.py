"""A simulated delivery network used for offline testing and the benchmark.

Nothing here contacts a real phone, SMS gateway or emergency service.
"""

from __future__ import annotations

import random


class OfflineError(RuntimeError):
    """Raised when the simulated device has no connectivity."""


class TransientError(RuntimeError):
    """Raised for a simulated packet loss on one attempt."""


class SimulatedTransport:
    def __init__(
        self,
        clock,
        online: bool = True,
        base_latency_s: float = 0.9,
        transient_fail_rate: float = 0.0,
        seed: int = 7,
    ):
        self.clock = clock
        self.online = bool(online)
        self.base_latency_s = float(base_latency_s)
        self.transient_fail_rate = float(transient_fail_rate)
        self.rng = random.Random(seed)
        self.received: dict[str, dict] = {}
        self.delivery_log: list[dict] = []
        self.attempts = 0
        self.failed_attempts = 0
        self.duplicates = 0

    def send(self, message: dict) -> dict:
        """Deliver one message; idempotent by ``message_id`` (exactly once)."""
        self.attempts += 1
        if not self.online:
            raise OfflineError("network unavailable")
        if self.transient_fail_rate and self.rng.random() < self.transient_fail_rate:
            self.failed_attempts += 1
            raise TransientError("simulated packet loss")
        mid = message["message_id"]
        if mid in self.received:
            self.duplicates += 1
            return dict(self.received[mid]["receipt"])
        latency = self.base_latency_s * (0.5 + self.rng.random())
        receipt = {
            "message_id": mid,
            "recipient_id": message["recipient_id"],
            "channel": message["channel"],
            "delivered_at": round(self.clock.now() + latency, 3),
        }
        self.received[mid] = {"attempts": 1, "receipt": receipt}
        self.delivery_log.append(receipt)
        return receipt
