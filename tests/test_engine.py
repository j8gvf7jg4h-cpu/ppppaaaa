import json

import pytest

from witnessseal.access import AccessDenied, LockedOut
from witnessseal.clock import ManualClock
from witnessseal.engine import (
    DEFAULT_CANCEL_PIN,
    DEFAULT_DURESS_PIN,
    DEFAULT_PASSPHRASE,
    TAMPER_MODES,
    WitnessSeal,
)
from witnessseal.report import DISCLAIMER
from witnessseal.util import iso_local


# ------------------------------------------------------------------ journeys
def test_normal_journey_is_not_flagged(eng):
    j = eng.start_journey("normal")
    assert j["kind"] == "normal" and j["assessment"]["flagged"] is False
    assert j["checkin"] is None
    kinds = [r["kind"] for r in eng.vault.list_records(j["journey_id"])]
    assert kinds == ["journey_checkpoint", "assessment"]


def test_distress_journey_raises_checkin_not_alert(eng):
    j = eng.start_journey("distress")
    assert j["assessment"]["flagged"] is True
    assert j["checkin"]["status"] == "open"
    assert eng.incidents == {}  # nothing was sent or opened automatically
    assert eng.outbox.counts()["total"] == 0
    kinds = [r["kind"] for r in eng.vault.list_records(j["journey_id"])]
    assert kinds == ["journey_checkpoint", "assessment", "checkin_prompt"]


def test_bad_journey_kind_raises(eng):
    with pytest.raises(ValueError):
        eng.start_journey("chaos")


def test_checkin_ok_dismisses_without_alert(eng):
    eng.start_journey("distress")
    r = eng.respond_checkin(True)
    assert r["ok"] and r["status"] == "dismissed_ok"
    assert eng.current_journey["status"] == "closed"
    assert eng.outbox.counts()["total"] == 0
    assert eng.incidents == {}


def test_checkin_help_arms_alert(eng):
    eng.start_journey("distress")
    r = eng.respond_checkin(False)
    assert r["ok"] and r["status"] == "help_requested"
    inc = eng.incidents[eng.active_incident_id]
    assert inc["status"] == "ARMED" and inc["method"] == "checkin_help"
    assert eng.respond_checkin(True)["ok"] is False  # no open check-in any more


def test_respond_checkin_without_prompt(eng):
    eng.start_journey("normal")
    assert eng.respond_checkin(True) == {"ok": False, "reason": "no_open_checkin"}


# ---------------------------------------------------------------- activation
def test_activate_unknown_method_raises(eng):
    with pytest.raises(ValueError):
        eng.activate("scream")


def test_activate_arms_with_grace_window(eng):
    r = eng.activate("triple_tap")
    assert r["already_armed"] is False
    assert r["remaining_s"] == pytest.approx(15.0)
    assert r["incident"]["status"] == "ARMED"
    assert r["decoy"]["screen"] == "screen_off"
    assert eng.state()["armed"]["state"] == "armed"


def test_duress_pin_shows_decoy_screen(eng):
    r = eng.activate("duress_pin")
    assert r["decoy"]["message"] == "Incorrect PIN. Try again."
    assert r["decoy"]["screen"] == "lock_pin_error"


def test_second_activation_returns_same_armed_incident(eng):
    a = eng.activate("triple_tap")
    b = eng.activate("safe_phrase")
    assert b["already_armed"] is True
    assert b["incident"]["incident_id"] == a["incident"]["incident_id"]
    assert len(eng.incidents) == 1


def test_grace_window_cancel_means_nothing_left(eng):
    eng.activate("duress_pin")
    eng.advance(5)
    assert eng.cancel("0000")["ok"] is False
    res = eng.cancel(DEFAULT_CANCEL_PIN)
    assert res["ok"] and res["previous_state"] == "armed" and res["cancellation_notices"] == 0
    assert eng.incidents[eng.active_incident_id]["status"] == "CANCELLED_FALSE_ALARM"
    assert eng.outbox.counts()["total"] == 0
    later = eng.advance(30)
    assert later["dispatched"] is False


def test_dispatch_after_grace_and_delivery_to_all_recipients(eng):
    eng.activate("triple_tap")
    assert eng.advance(14)["dispatched"] is False
    out = eng.advance(2)
    assert out["dispatched"] is True
    inc = eng.incidents[eng.active_incident_id]
    assert inc["status"] == "ALERT_DISPATCHED"
    counts = eng.outbox.counts(inc["incident_id"])
    assert counts["total"] == 4 and counts["DELIVERED"] == 4 and counts["pending"] == 0
    assert {m.recipient_id for m in eng.outbox.all(inc["incident_id"])} == {"rcp_flatmate", "rcp_sister", "rcp_campus", "rcp_neighbour"}


def test_alert_payloads_are_minimal_per_scope(eng):
    eng.activate("triple_tap")
    eng.advance(16)
    inc = eng.incidents[eng.active_incident_id]
    by = {m.recipient_id: m.payload for m in eng.outbox.all(inc["incident_id"])}
    assert "coarse_location" not in by["rcp_campus"]
    for rid in ("rcp_flatmate", "rcp_sister", "rcp_neighbour"):
        assert "coarse_location" in by[rid]
        assert by[rid]["coarse_location"]["precision_m"] in (250, 500, 1000)
        blob = json.dumps(by[rid])
        assert str(inc["location"]["lat"]) not in blob  # exact coordinate never copied
    assert by["rcp_neighbour"]["coarse_location"]["precision_m"] == 1000
    assert "coarse_location" not in by["rcp_campus"]["disclosure_fields"]


def test_acknowledgement_marks_incident(eng):
    eng.activate("triple_tap")
    eng.advance(16)
    res = eng.acknowledge(recipient_id="rcp_sister")
    assert res["ok"] is True
    assert eng.incidents[eng.active_incident_id]["status"] == "ACKNOWLEDGED"
    msg = eng.outbox.get(res["message"]["message_id"])
    assert msg.state == "ACKNOWLEDGED" and msg.ack_at is not None


def test_acknowledge_without_messages(eng):
    assert eng.acknowledge(recipient_id="rcp_sister")["ok"] is False
    eng.activate("triple_tap")
    assert eng.acknowledge(recipient_id="rcp_sister")["ok"] is False  # still queued/armed


def test_cancel_after_dispatch_sends_notices(eng):
    eng.activate("triple_tap")
    eng.advance(16)
    res = eng.cancel(DEFAULT_CANCEL_PIN)
    assert res["ok"] and res["previous_state"] == "dispatched" and res["cancellation_notices"] == 4
    inc = eng.incidents[eng.active_incident_id]
    assert inc["status"] == "CANCELLED_FALSE_ALARM"
    msgs = eng.outbox.all(inc["incident_id"])
    assert len(msgs) == 8
    notices = [m for m in msgs if m.payload["type"] == "witnessseal.cancelled"]
    assert len(notices) == 4 and all(m.state == "DELIVERED" for m in notices)
    assert "False alarm" in notices[0].payload["message"]


def test_cancel_without_alert(eng):
    assert eng.cancel(DEFAULT_CANCEL_PIN)["ok"] is False


# -------------------------------------------------------------------- offline
def test_offline_alert_is_queued_then_synced(eng):
    eng.activate("safe_phrase")
    eng.set_network(False)
    out = eng.advance(16)
    assert out["dispatched"] is True
    inc = eng.incidents[eng.active_incident_id]
    c = eng.outbox.counts(inc["incident_id"])
    assert inc["status"] == "ALERT_QUEUED" and c["pending"] == 4 and c["DELIVERED"] == 0
    eng.advance(300)
    assert eng.outbox.counts(inc["incident_id"])["pending"] == 4  # still pending after 5 min offline
    assert eng.transport.online is False
    eng.set_network(True)
    c = eng.outbox.counts(inc["incident_id"])
    assert c["DELIVERED"] == 4 and c["pending"] == 0
    assert eng.incidents[inc["incident_id"]]["status"] == "ALERT_DISPATCHED"


def test_sync_without_incident(eng):
    res = eng.sync()
    assert res["counts"] == {} or res["counts"].get("total", 0) == 0


def test_advance_bounds(eng):
    with pytest.raises(ValueError):
        eng.advance(-1)
    with pytest.raises(ValueError):
        eng.advance(9999)


# ------------------------------------------------------------------- evidence
def test_stage_evidence_and_anchor_and_verify(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    r1 = eng.stage_evidence("witness_note", "synthetic note")
    r2 = eng.stage_evidence("audio_stub", b"\x00\x01synthetic-audio")
    anc = eng.anchor_now()
    ver = eng.verify_integrity()
    assert ver["ok"] and ver["n_anchors"] == 1 and anc["seq"] == ver["n_records"]
    assert r2["seq"] == r1["seq"] + 1
    assert eng.vault.read_record(r1["seq"]) == b"synthetic note"


def test_stage_evidence_without_incident_uses_vault_scope(eng):
    r = eng.stage_evidence("witness_note", "x")
    assert r["seq"] == 1


def test_verify_integrity_role_check(eng):
    with pytest.raises(AccessDenied):
        eng.verify_integrity("responder")
    assert eng.verify_integrity("owner")["ok"] is True


def test_merkle_proof_check(eng):
    eng.start_journey("distress")
    p = eng.check_proof(1)
    assert p["verified"] is True and len(p["path"]) >= 1


@pytest.mark.parametrize("mode", [m for m, _ in TAMPER_MODES])
def test_tamper_detected_and_restorable(eng, mode):
    eng.start_journey("distress")
    eng.anchor_now()
    eng.stage_evidence("witness_note", "synthetic note")
    t = eng.tamper(mode)
    assert t["detected"] is True and t["verification"]["ok"] is False
    assert eng.state()["vault"]["verification"]["ok"] is False
    assert eng.restore_vault()["ok"] is True
    assert eng.state()["vault"]["verification"]["ok"] is True


def test_unknown_tamper_mode_raises(eng):
    eng.start_journey("distress")
    with pytest.raises(ValueError):
        eng.tamper("nonsense")


# -------------------------------------------------------------------- report
def test_incident_report_structure_and_disclaimer(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    eng.advance(16)
    rep = eng.incident_report()
    assert rep["incident"]["ref"].startswith("WS-")
    assert rep["disclaimer"] == DISCLAIMER and "not a legal certification" in rep["disclaimer"]
    assert rep["verification"]["ok"] is True
    assert rep["merkle_proof_example"]["verified"] is True
    types = [c["type"] for c in rep["chronology"]]
    assert "journey_checkpoint" in types and "activation" in types and "alert_dispatched" in types and "delivery_receipts" in types
    assert len(rep["evidence"]) >= 4


def test_report_export_markdown_and_html(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    eng.advance(16)
    md = eng.report_markdown()
    html = eng.report_html()
    assert md.startswith("# WitnessSeal incident record — WS-")
    assert "Chronology" in md and "Integrity verification" in md and "not a legal certification" in md
    assert "<h1>WitnessSeal incident record" in html and "Chain valid" in html
    assert "automatic admissibility" in html


def test_report_without_incident_raises(eng):
    with pytest.raises(KeyError):
        eng.incident_report()


# ------------------------------------------------------------------ retention
def test_retention_choice_and_shred_with_tombstone(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    eng.advance(16)
    assert eng.set_retention(7)["retention_days"] == 7
    eng.clock.advance(7 * 86400 + 1)
    purged = eng.purge_expired()
    assert len(purged) == 1 and purged[0]["shredded_records"] > 0
    inc = eng.incidents[eng.active_incident_id]
    assert inc["shredded"] is True and inc["status"] == "CLOSED"
    kinds = [r["kind"] for r in eng.vault.list_records(inc["incident_id"])]
    assert kinds == ["retention_tombstone"]
    assert eng.vault.verify()["ok"] is True


def test_retention_invalid_choice(eng):
    with pytest.raises(ValueError):
        eng.set_retention(12)


def test_purge_does_not_touch_young_incidents(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    eng.advance(16)
    eng.set_retention(7)
    eng.clock.advance(6 * 86400)
    assert eng.purge_expired() == []


# --------------------------------------------------------------------- access
def test_passphrase_unlock_and_lockout(eng):
    assert eng.unlock(DEFAULT_PASSPHRASE) is True
    for _ in range(5):
        assert eng.unlock("wrong-passphrase") is False
    assert eng.access.is_locked() is True
    with pytest.raises(LockedOut):
        eng.unlock(DEFAULT_PASSPHRASE)
    eng.clock.advance(301)
    assert eng.unlock(DEFAULT_PASSPHRASE) is True


def test_responder_view_only_own_payload(eng):
    eng.activate("triple_tap")
    eng.advance(16)
    rv = eng.responder_view("rcp_campus")
    assert len(rv["messages"]) == 1
    assert rv["messages"][0]["payload"]["type"] == "witnessseal.possible_distress_alert"
    blob = json.dumps(rv).lower()
    assert "ciphertext" not in blob and "evidence" not in blob


def test_auditor_manifest_has_no_content_or_secret(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    eng.advance(16)
    man = eng.auditor_manifest()
    blob = json.dumps(man).lower()
    assert "ciphertext" not in blob and "wrap" not in blob and "private" not in blob
    assert man["n_records"] >= 4 and man["public_key"]


def test_role_denials(eng):
    for role, action in [("responder", "read_evidence"), ("auditor", "read_evidence"), ("responder", "seal_evidence"), ("auditor", "export_report")]:
        with pytest.raises(AccessDenied):
            eng.access.check(role, action)


def test_disclosures_preview_before_and_after_activation(eng):
    assert eng.disclosures_preview() == []
    eng.activate("duress_pin")
    prev = eng.disclosures_preview()
    assert len(prev) == 4
    campus = next(p for p in prev if p["recipient_id"] == "rcp_campus")
    assert "coarse_location" not in campus["payload"]


def test_state_has_all_sections(eng):
    eng.start_journey("distress")
    eng.activate("triple_tap")
    st = eng.state()
    for k in ("now_text", "journey", "incident", "armed", "remaining_s", "recipients", "disclosures", "network", "outbox", "vault", "access", "events", "tamper_modes", "retention_choices", "model"):
        assert k in st
    assert st["network"]["online"] is True
    assert st["vault"]["verification"]["ok"] is True
    assert st["tamper_modes"][0]["mode"] == TAMPER_MODES[0][0]


def test_incident_can_restart_after_dispatch(eng):
    eng.activate("triple_tap")
    eng.advance(16)
    first = eng.active_incident_id
    eng.activate("duress_pin")
    assert eng.active_incident_id != first
    assert len(eng.incidents) == 2
