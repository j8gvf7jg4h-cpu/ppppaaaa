from witnessseal.clock import ManualClock
from witnessseal.outbox import Outbox
from witnessseal.transport import OfflineError, SimulatedTransport, TransientError
from witnessseal.util import canonical, sha256_hex


def _payload(i):
    return {"type": "witnessseal.possible_distress_alert", "incident_ref": "WS-ABC123", "seq": i}


def make(online=True, fail=0.0, seed=1):
    clock = ManualClock()
    tr = SimulatedTransport(clock, online=online, base_latency_s=0.9, transient_fail_rate=fail, seed=seed)
    ob = Outbox(clock, tr)
    return ob, tr, clock


def test_queue_sets_queued_fields():
    ob, tr, clock = make(online=False)
    p = _payload(1)
    m = ob.queue("inc_1", "rcp_a", "push", p, sha256_hex(canonical(p)))
    assert m.state == "QUEUED" and m.attempts == 0 and m.created_at == clock.now()
    assert m.payload_hash == sha256_hex(canonical(p))


def test_queue_is_idempotent_by_message_id():
    ob, tr, clock = make(online=False)
    p = _payload(1)
    a = ob.queue("inc_1", "rcp_a", "push", p, "h", message_id="msg_x")
    b = ob.queue("inc_1", "rcp_a", "push", p, "h", message_id="msg_x")
    assert a is b and len(ob.all()) == 1


def test_offline_flush_keeps_messages_queued():
    ob, tr, clock = make(online=False)
    for i in range(3):
        ob.queue("inc_1", f"rcp_{i}", "push", _payload(i), "h")
    res = ob.flush()
    assert res["sent"] == 0 and res["pending"] == 3
    assert len(tr.received) == 0
    assert ob.counts()["pending"] == 3 and ob.counts()["total"] == 3


def test_transport_raises_offline_error():
    clock = ManualClock()
    tr = SimulatedTransport(clock, online=False)
    try:
        tr.send({"message_id": "m", "recipient_id": "r", "channel": "c", "payload": {}})
        assert False, "expected OfflineError"
    except OfflineError:
        pass


def test_online_flush_sent_then_poll_delivers():
    ob, tr, clock = make(online=True)
    for i in range(3):
        ob.queue("inc_1", f"rcp_{i}", "push", _payload(i), "h")
    res = ob.flush()
    assert res["sent"] == 3 and res["pending"] == 0
    assert ob.counts()["SENT"] == 3 and ob.counts()["DELIVERED"] == 0
    clock.advance(10)
    promoted = ob.poll()
    assert promoted == 3 and ob.counts()["DELIVERED"] == 3


def test_retry_after_lost_receipt_does_not_duplicate():
    ob, tr, clock = make(online=True)
    ob.queue("inc_1", "rcp_a", "push", _payload(1), "h")
    ob.flush()
    clock.advance(10)
    ob.poll()
    # pretend the receipt was lost and the same message is sent again
    receipt = tr.send({"message_id": ob.all()[0].message_id, "recipient_id": "rcp_a", "channel": "push", "payload": _payload(1)})
    assert len(tr.delivery_log) == 1 and tr.duplicates == 1
    assert receipt == tr.received[ob.all()[0].message_id]["receipt"]


def test_transient_failures_are_retried():
    ob, tr, clock = make(online=True, fail=1.0, seed=3)  # every attempt fails
    ob.queue("inc_1", "rcp_a", "push", _payload(1), "h")
    res = ob.flush(max_attempts=3)
    assert res["sent"] == 0
    m = ob.all()[0]
    assert m.state == "FAILED" and m.attempts == 3 and tr.failed_attempts == 3


def test_acknowledge_only_after_delivery_and_sets_time():
    ob, tr, clock = make(online=True)
    m = ob.queue("inc_1", "rcp_a", "push", _payload(1), "h")
    assert ob.acknowledge(m.message_id) is False  # still queued
    ob.flush()
    assert ob.acknowledge(m.message_id) is True  # SENT is acceptable (recipient got it)
    assert m.state == "ACKNOWLEDGED" and m.ack_at == clock.now()
    assert ob.acknowledge("nope") is False


def test_counts_by_incident():
    ob, tr, clock = make(online=True)
    ob.queue("inc_1", "rcp_a", "push", _payload(1), "h")
    ob.queue("inc_2", "rcp_b", "push", _payload(2), "h")
    ob.flush()
    assert ob.counts("inc_1")["total"] == 1 and ob.counts("inc_2")["total"] == 1
    assert len(ob.pending("inc_1")) == 0 and len(ob.in_flight("inc_1")) == 1


def test_snapshot_encrypted_hides_payload():
    ob, tr, clock = make(online=False)
    ob.queue("inc_1", "rcp_a", "push", {"note": "SECRET-NOTE-XYZ"}, "h")
    nonce, ct = ob.snapshot_encrypted(b"k" * 32)
    assert b"SECRET-NOTE-XYZ" not in ct
    restored = Outbox.from_snapshot_encrypted(b"k" * 32, nonce, ct)
    assert restored.all()[0].payload["note"] == "SECRET-NOTE-XYZ"


def test_transient_error_type_exists():
    assert issubclass(TransientError, RuntimeError)
