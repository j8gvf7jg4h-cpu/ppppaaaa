import pytest

from witnessseal.clock import ManualClock
from witnessseal.engine import WitnessSeal
from witnessseal.web import create_app


@pytest.fixture
def client(model):
    eng = WitnessSeal(clock=ManualClock(), seed=20261224, model=model)
    app = create_app(eng)
    app.testing = True
    return app.test_client()


def test_index_serves_dashboard(client):
    r = client.get("/")
    assert r.status_code == 200
    body = r.data.decode("utf-8")
    assert "WitnessSeal" in body and "Select Your Problem Statement" not in body
    head = body.split("<script>")[0]
    assert "http://" not in head.replace("http://www.w3.org", "")  # no external links in the page shell
    assert "https://" not in head
    assert "cdn" not in body.lower()


def test_state_endpoint(client):
    j = client.get("/api/state").get_json()
    assert j["ok"] and "vault" in j["state"] and j["state"]["incident"] is None


def test_journey_and_checkin_flow(client):
    j = client.post("/api/journey", json={"kind": "distress"}).get_json()
    assert j["ok"] and j["state"]["journey"]["assessment"]["flagged"] is True
    j2 = client.post("/api/checkin", json={"okay": True}).get_json()
    assert j2["checkin"]["status"] == "dismissed_ok"
    j3 = client.post("/api/journey", json={"kind": "normal"}).get_json()
    assert j3["state"]["journey"]["kind"] == "normal"


def test_activation_advance_ack_flow(client):
    client.post("/api/journey", json={"kind": "distress"})
    a = client.post("/api/activate", json={"method": "duress_pin"}).get_json()
    assert a["activation"]["decoy"]["message"] == "Incorrect PIN. Try again."
    assert a["state"]["armed"]["state"] == "armed"
    adv = client.post("/api/advance", json={"seconds": 16}).get_json()
    assert adv["advance"]["dispatched"] is True
    assert adv["state"]["outbox"]["counts"]["DELIVERED"] == 4
    ack = client.post("/api/ack", json={"recipient_id": "rcp_sister"}).get_json()
    assert ack["ack"]["ok"] is True
    assert ack["state"]["incident"]["status"] == "ACKNOWLEDGED"


def test_cancel_endpoint(client):
    client.post("/api/activate", json={"method": "triple_tap"})
    bad = client.post("/api/cancel", json={"pin": "0000"}).get_json()
    assert bad["cancel"]["ok"] is False
    good = client.post("/api/cancel", json={"pin": "7315"}).get_json()
    assert good["cancel"]["ok"] is True
    assert good["state"]["incident"]["status"] == "CANCELLED_FALSE_ALARM"


def test_network_offline_and_sync(client):
    client.post("/api/journey", json={"kind": "distress"})
    off = client.post("/api/network", json={"online": False}).get_json()
    assert off["state"]["network"]["online"] is False
    client.post("/api/activate", json={"method": "safe_phrase"})
    adv = client.post("/api/advance", json={"seconds": 16}).get_json()
    assert adv["state"]["incident"]["status"] == "ALERT_QUEUED"
    assert adv["state"]["outbox"]["counts"]["pending"] == 4
    on = client.post("/api/network", json={"online": True}).get_json()
    assert on["state"]["outbox"]["counts"]["DELIVERED"] == 4
    sync = client.post("/api/sync", json={}).get_json()
    assert sync["ok"]


def test_vault_verify_tamper_restore_endpoints(client):
    client.post("/api/journey", json={"kind": "distress"})
    client.post("/api/anchor", json={})
    v = client.post("/api/verify", json={}).get_json()
    assert v["verification"]["ok"] is True
    t = client.post("/api/tamper", json={"mode": "signature_forge"}).get_json()
    assert t["tamper"]["detected"] is True
    assert t["state"]["vault"]["verification"]["ok"] is False
    r = client.post("/api/restore", json={}).get_json()
    assert r["verification"]["ok"] is True


def test_stage_evidence_endpoints(client):
    n = client.post("/api/stage", json={"kind": "audio_stub"}).get_json()
    assert n["staged"]["seq"] == 1
    note = client.post("/api/stage", json={"kind": "witness_note", "text": "my synthetic note"}).get_json()
    assert note["staged"]["seq"] == 2
    assert note["state"]["vault"]["n_records"] == 2


def test_retention_endpoint(client):
    client.post("/api/activate", json={"method": "triple_tap"})
    r = client.post("/api/retention", json={"days": 90}).get_json()
    assert r["retention"]["ok"] is True and r["state"]["incident"]["retention_days"] == 90


def test_report_html_route(client):
    empty = client.get("/report")
    assert empty.status_code == 200 and b"No incident yet" in empty.data
    client.post("/api/journey", json={"kind": "distress"})
    client.post("/api/activate", json={"method": "triple_tap"})
    client.post("/api/advance", json={"seconds": 16})
    r = client.get("/report")
    assert r.status_code == 200
    body = r.data.decode("utf-8")
    assert "WitnessSeal incident record" in body and "not a legal certification" in body
    api = client.get("/api/report").get_json()
    assert api["ok"] and api["report"]["verification"]["ok"] is True


def test_reset_endpoint(client):
    client.post("/api/activate", json={"method": "triple_tap"})
    r = client.post("/api/reset", json={}).get_json()
    assert r["state"]["incident"] is None
    assert r["state"]["vault"]["n_records"] == 0
