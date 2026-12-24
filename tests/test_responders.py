import math

import pytest

from witnessseal.responders import (
    ALLOWED_SCOPES,
    NEVER_SHARED,
    Recipient,
    build_payload,
    check_recipient,
    default_recipients,
    find_unauthorised,
    payload_hash,
    preview_all,
    short_ref,
)
from witnessseal.util import mask_email, mask_phone, round_coarse

EXACT = {"lat": 37.566512, "lon": 126.978034}


def _distance_m(lat1, lon1, lat2, lon2):
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def test_four_default_fictional_recipients_with_consent():
    rs = default_recipients()
    assert len(rs) == 4
    assert all("fictional" in r.name.lower() for r in rs)
    assert all(r.consent_ref and r.verified and r.active for r in rs)
    assert all(set(r.scopes) <= ALLOWED_SCOPES for r in rs)


def test_campus_desk_has_no_location_scope():
    campus = next(r for r in default_recipients() if r.id == "rcp_campus")
    assert "coarse_location" not in campus.scopes
    p = build_payload(campus, "inc_abc", 1.0, EXACT, "2026-12-24 09:00:00 KST")
    assert "coarse_location" not in p
    assert p["disclosure_fields"] == ["alert", "incident_ref", "time"]


def test_payload_has_coarse_location_only_within_grid():
    sister = next(r for r in default_recipients() if r.id == "rcp_sister")
    p = build_payload(sister, "inc_abc", 1.0, EXACT, "t")
    assert "lat" not in p and "lon" not in p
    d = _distance_m(EXACT["lat"], EXACT["lon"], p["coarse_location"]["lat"], p["coarse_location"]["lon"])
    assert d <= sister.location_precision_m
    assert p["coarse_location"]["precision_m"] == 250
    assert p["coarse_location"]["lat"] != EXACT["lat"]
    assert "coarse_location" in p["disclosure_fields"]


def test_coarser_recipient_gets_coarser_grid():
    neigh = next(r for r in default_recipients() if r.id == "rcp_neighbour")
    p = build_payload(neigh, "inc_abc", 1.0, EXACT, "t")
    assert p["coarse_location"]["precision_m"] == 1000
    d = _distance_m(EXACT["lat"], EXACT["lon"], p["coarse_location"]["lat"], p["coarse_location"]["lon"])
    assert d <= 1000


def test_round_coarse_is_coarser_than_requested():
    lat, lon = round_coarse(37.566512, 126.978034, 250)
    assert lat != 37.566512 and lon != 126.978034
    assert _distance_m(37.566512, 126.978034, lat, lon) <= 250


def test_round_coarse_rejects_bad_precision():
    with pytest.raises(ValueError):
        round_coarse(1, 2, 0)


def test_payload_never_contains_evidence_or_identity_claims():
    for r in default_recipients():
        p = build_payload(r, "inc_abc", 1.0, EXACT, "t")
        blob = str(p).lower()
        for forbidden in ("evidence", "ciphertext", "suspect", "offender", "crime", "audio"):
            assert forbidden not in blob
        assert p["type"] == "witnessseal.possible_distress_alert"
        assert "please check in" in p["message"].lower() or "check on them" in p["message"].lower()


def test_payload_hides_incident_id_behind_short_ref():
    p = build_payload(default_recipients()[0], "inc_secret_123456", 1.0, EXACT, "t")
    assert "inc_secret_123456" not in str(p)
    assert p["incident_ref"] == short_ref("inc_secret_123456")
    assert p["incident_ref"].startswith("WS-")


def test_inactive_or_unverified_recipient_is_rejected():
    base = default_recipients()[0]
    inactive = Recipient(**{**base.to_dict(), "scopes": frozenset(base.scopes), "active": False})
    with pytest.raises(PermissionError):
        check_recipient(inactive)
    unverified = Recipient(**{**base.to_dict(), "scopes": frozenset(base.scopes), "verified": False})
    with pytest.raises(PermissionError):
        check_recipient(unverified)


def test_unknown_scope_is_rejected():
    base = default_recipients()[0]
    bad = Recipient(**{**base.to_dict(), "scopes": frozenset({"alert", "full_track"})})
    with pytest.raises(PermissionError):
        check_recipient(bad)


def test_unauthorised_recipient_detection():
    rs = default_recipients()
    assert find_unauthorised(rs, "rcp_stranger") is True
    assert find_unauthorised(rs, "rcp_sister") is False


def test_preview_all_hashes_and_skips_inactive():
    rs = default_recipients()
    base = rs[0]
    rs.append(Recipient(**{**base.to_dict(), "id": "rcp_off", "scopes": frozenset(base.scopes), "active": False}))
    prev = preview_all(rs, "inc_1", 1.0, EXACT, "t")
    assert len(prev) == 5
    skipped = [p for p in prev if p.get("skipped")]
    assert len(skipped) == 1 and skipped[0]["recipient_id"] == "rcp_off"
    live = [p for p in prev if not p.get("skipped")]
    assert live[0]["payload_sha256"] == payload_hash(live[0]["payload"])[:16]


def test_never_shared_list_is_explicit():
    assert any("evidence" in x for x in NEVER_SHARED)
    assert any("exact" in x for x in NEVER_SHARED)


def test_mask_helpers():
    assert mask_phone("+82 10-0000-4321").endswith("4321")
    assert "0000" not in mask_phone("+82 10-0000-4321")
    assert mask_email("someone@example.com") == "s***@example.com"
    assert mask_email("nonsense") == "***"
