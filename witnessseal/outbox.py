"""Store-and-forward outbox: queue while offline, synchronise when connected.

Messages live in the encrypted local store; while the device is offline they
stay ``QUEUED`` (and the UI shows "pending delivery").  When connectivity
returns the queue is flushed in order.  Delivery is idempotent by
``message_id`` so a retry after a lost receipt cannot double-send.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

from .crypto import aes_open, aes_seal
from .transport import OfflineError, TransientError
from .util import canonical, new_id

STATES = ["QUEUED", "SENT", "DELIVERED", "ACKNOWLEDGED", "FAILED"]


@dataclass
class OutboxMessage:
    message_id: str
    incident_id: str
    recipient_id: str
    channel: str
    payload: dict
    payload_hash: str
    created_at: float
    state: str = "QUEUED"
    attempts: int = 0
    sent_at: float | None = None
    delivered_at: float | None = None
    ack_at: float | None = None
    last_error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class Outbox:
    def __init__(self, clock, transport):
        self.clock = clock
        self.transport = transport
        self._messages: dict[str, OutboxMessage] = {}
        self._order: list[str] = []

    # ---------------------------------------------------------------- queue
    def queue(self, incident_id: str, recipient_id: str, channel: str, payload: dict, payload_hash: str, message_id: str | None = None) -> OutboxMessage:
        mid = message_id or new_id("msg", 8)
        if mid in self._messages:  # idempotent queueing
            return self._messages[mid]
        msg = OutboxMessage(
            message_id=mid,
            incident_id=incident_id,
            recipient_id=recipient_id,
            channel=channel,
            payload=payload,
            payload_hash=payload_hash,
            created_at=self.clock.now(),
        )
        self._messages[mid] = msg
        self._order.append(mid)
        return msg

    # -------------------------------------------------------------- queries
    def get(self, message_id: str) -> OutboxMessage | None:
        return self._messages.get(message_id)

    def all(self, incident_id: str | None = None) -> list[OutboxMessage]:
        msgs = [self._messages[m] for m in self._order]
        if incident_id is not None:
            msgs = [m for m in msgs if m.incident_id == incident_id]
        return msgs

    def pending(self, incident_id: str | None = None) -> list[OutboxMessage]:
        return [m for m in self.all(incident_id) if m.state in ("QUEUED", "FAILED")]

    def in_flight(self, incident_id: str | None = None) -> list[OutboxMessage]:
        return [m for m in self.all(incident_id) if m.state == "SENT"]

    def counts(self, incident_id: str | None = None) -> dict:
        c = {s: 0 for s in STATES}
        for m in self.all(incident_id):
            c[m.state] = c.get(m.state, 0) + 1
        c["total"] = sum(c[s] for s in STATES)
        c["pending"] = c["QUEUED"] + c["FAILED"]
        return c

    # ---------------------------------------------------------------- flush
    def flush(self, max_attempts: int = 8) -> dict:
        """Try to send every queued message, oldest first.  Stops when offline."""
        sent = 0
        failed = 0
        for m in self.all():
            if m.state not in ("QUEUED", "FAILED"):
                continue
            for _ in range(max_attempts):
                try:
                    m.attempts += 1
                    receipt = self.transport.send({"message_id": m.message_id, "recipient_id": m.recipient_id, "channel": m.channel, "payload": m.payload})
                except OfflineError:
                    m.last_error = "offline"
                    break
                except TransientError as exc:
                    m.last_error = str(exc)
                    if m.attempts >= max_attempts:
                        m.state = "FAILED"
                        break
                    continue
                m.state = "SENT"
                m.sent_at = self.clock.now()
                m.delivered_at = receipt["delivered_at"]
                m.last_error = None
                sent += 1
                break
            if m.state in ("QUEUED", "FAILED") and m.attempts and m.last_error:
                failed += 1
        return {"sent": sent, "pending": len(self.pending())}

    def poll(self) -> int:
        """Promote SENT messages whose receipt time has arrived to DELIVERED."""
        now = self.clock.now()
        promoted = 0
        for m in self.all():
            if m.state == "SENT" and m.delivered_at is not None and m.delivered_at <= now:
                m.state = "DELIVERED"
                promoted += 1
        return promoted

    def acknowledge(self, message_id: str) -> bool:
        m = self._messages.get(message_id)
        if m is None or m.state not in ("SENT", "DELIVERED"):
            return False
        m.state = "ACKNOWLEDGED"
        m.ack_at = self.clock.now()
        return True

    # ------------------------------------------------------- encrypted store
    def snapshot_bytes(self) -> bytes:
        return canonical({"messages": [m.to_dict() for m in self.all()]})

    def snapshot_encrypted(self, key: bytes) -> tuple[bytes, bytes]:
        """Queue contents as they would sit on disk: AES-256-GCM ciphertext."""
        return aes_seal(key, self.snapshot_bytes(), b"witnessseal-outbox-v1")

    @staticmethod
    def from_snapshot_encrypted(key: bytes, nonce: bytes, ciphertext: bytes) -> "Outbox":  # pragma: no cover - helper
        import json

        data = json.loads(aes_open(key, nonce, ciphertext, b"witnessseal-outbox-v1"))
        box = Outbox.__new__(Outbox)
        box.clock = None  # type: ignore[assignment]
        box.transport = None  # type: ignore[assignment]
        box._messages = {}
        box._order = []
        for d in data["messages"]:
            m = OutboxMessage(**d)
            box._messages[m.message_id] = m
            box._order.append(m.message_id)
        return box
