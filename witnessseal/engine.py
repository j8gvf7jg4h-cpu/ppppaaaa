"""WitnessSeal engine: orchestrates assessment, activation, disclosure,
delivery, evidence sealing, retention and reporting.

All scenarios here are synthetic: no real person, device, network or
emergency service is contacted.
"""

from __future__ import annotations

import hmac
import json
import random
from pathlib import Path

import numpy as np

from .access import AccessController, AccessDenied, LockedOut
from .activation import METHOD_INFO, ActivationController, decoy_response
from .assessment import MODEL_VERSION, Assessment, DistressModel, select_threshold
from .clock import Clock, ManualClock
from .crypto import KDF_N, CryptoError, derive_master_key, unwrap_key
from .outbox import Outbox
from .report import build_incident_report, report_to_html, report_to_markdown
from .responders import (
    NEVER_SHARED,
    build_payload,
    default_recipients,
    find_unauthorised,
    payload_hash,
    preview_all,
    short_ref,
)
from .simulator import ARCHETYPE_LABELS, DISTRESS_ARCHETYPES, NORMAL_ARCHETYPES, sample_window, signals_for_display
from .transport import SimulatedTransport
from .util import GENESIS_HASH, iso_local, iso_utc, new_id
from .vault import EvidenceVault, verify_merkle_proof

DEFAULT_PASSPHRASE = "witness-seal-demo-2026"
DEFAULT_CANCEL_PIN = "7315"
DEFAULT_DURESS_PIN = "1109"
RETENTION_CHOICES = (7, 30, 90)

STATUS_LABELS = {
    "ARMED": "Armed — grace window running",
    "ALERT_QUEUED": "Alert queued (offline) — pending delivery",
    "ALERT_DISPATCHED": "Alert dispatched",
    "ACKNOWLEDGED": "Acknowledged by a recipient",
    "CANCELLED_FALSE_ALARM": "Cancelled — false alarm",
    "CLOSED": "Closed",
}

TAMPER_MODES = [
    ("ciphertext_bitflip", "Flip a ciphertext bit"),
    ("timestamp_edit", "Edit a timestamp"),
    ("meta_edit", "Edit public metadata"),
    ("signature_forge", "Forge / re-sign with a rogue key"),
    ("edit_and_rehash", "Edit and recompute the hash"),
    ("delete_record", "Delete a record"),
    ("reorder_records", "Reorder records"),
    ("truncate_tail", "Truncate the ledger tail"),
    ("replay_old_record", "Replay an old valid record"),
]


def train_default_model(seed: int = 20261224, max_fpr: float = 0.005, n_train: int = 2400, n_val: int = 1200) -> DistressModel:
    """Fit the model and choose its threshold on a validation split."""
    from .simulator import generate_dataset, to_matrix

    ds = generate_dataset(seed=seed, n_train=n_train, n_val=n_val, n_test=10)
    model = DistressModel(random_state=seed).fit(ds["train"])
    vx, vy = to_matrix(ds["val"])
    probs = model.clf.predict_proba(model.scaler.transform(vx))[:, 1]
    from .assessment import select_threshold

    model.threshold = select_threshold(probs, vy, max_fpr=max_fpr)
    return model


_DEFAULT_MODEL_CACHE: dict = {}


def get_default_model(seed: int = 20261224) -> DistressModel:
    """Train once per process and reuse (training takes under a second)."""
    if seed not in _DEFAULT_MODEL_CACHE:
        _DEFAULT_MODEL_CACHE[seed] = train_default_model(seed=seed)
    return _DEFAULT_MODEL_CACHE[seed]


class WitnessSeal:
    def __init__(
        self,
        passphrase: str = DEFAULT_PASSPHRASE,
        clock: Clock | None = None,
        seed: int = 20261224,
        grace_s: float = 15.0,
        cancel_pin: str = DEFAULT_CANCEL_PIN,
        duress_pin: str = DEFAULT_DURESS_PIN,
        model: DistressModel | None = None,
        recipients=None,
        kdf_n: int = KDF_N,
    ):
        self.clock = clock or ManualClock()
        self.seed = seed
        self.rng = random.Random(seed)
        self.grace_s = float(grace_s)
        self.vault = EvidenceVault(self.clock, passphrase, kdf_n=kdf_n)
        self.activation = ActivationController(self.clock, grace_s=grace_s, cancel_pin=cancel_pin, duress_pin=duress_pin)
        self.transport = SimulatedTransport(self.clock, online=True, seed=seed)
        self.outbox = Outbox(self.clock, self.transport)
        self.access = AccessController(self.clock)
        self.recipients = list(recipients) if recipients is not None else default_recipients()
        self.model = model if model is not None else get_default_model(seed)
        self.incidents: dict[str, dict] = {}
        self.incident_order: list[str] = []
        self.active_incident_id: str | None = None
        self.events: list[dict] = []
        self.current_journey: dict | None = None
        self.unlocked = True
        self._last_good: dict | None = None
        self.demo_lat = 37.5665
        self.demo_lon = 126.9780

    # ------------------------------------------------------------------ util
    def _event(self, incident_id: str | None, etype: str, detail: str = "") -> dict:
        ev = {
            "n": len(self.events) + 1,
            "ts": round(self.clock.now(), 3),
            "time": iso_local(self.clock.now()),
            "incident_id": incident_id,
            "type": etype,
            "detail": detail,
        }
        self.events.append(ev)
        return ev

    def _demo_location(self) -> dict:
        return {"lat": round(self.demo_lat + self.rng.uniform(-0.002, 0.002), 5), "lon": round(self.demo_lon + self.rng.uniform(-0.002, 0.002), 5)}

    def pick_scenario(self, kind: str) -> tuple[dict, Assessment]:
        """Draw a synthetic checkpoint whose assessment fits the requested kind."""
        if kind == "normal":
            pool = NORMAL_ARCHETYPES
        elif kind == "distress":
            pool = DISTRESS_ARCHETYPES
        else:
            raise ValueError("kind must be 'normal' or 'distress'")
        for _ in range(600):
            arche = pool[self.rng.randrange(len(pool))]
            s = sample_window(arche, np.random.default_rng(self.rng.randrange(1 << 31)))
            a = self.model.assess(s["features"])
            if (kind == "distress") == a.flagged:
                return s, a
        raise RuntimeError("could not draw a matching synthetic scenario")  # pragma: no cover

    # --------------------------------------------------------------- journey
    def start_journey(self, kind: str = "normal") -> dict:
        sample, assessment = self.pick_scenario(kind)
        ts = self.clock.now()
        jid = new_id("jny")
        j = {
            "journey_id": jid,
            "kind": kind,
            "archetype": sample["archetype"],
            "archetype_label": ARCHETYPE_LABELS[sample["archetype"]],
            "started_at": ts,
            "started_at_text": iso_local(ts),
            "status": "active",
            "features": sample["features"],
            "signals": signals_for_display(sample["features"]),
            "assessment": assessment.to_dict(),
            "location": self._demo_location(),
            "checkin": None,
            "synthetic": True,
        }
        if assessment.flagged:
            j["checkin"] = {"prompted_at": ts, "status": "open", "text": assessment.prompt}
        self.current_journey = j
        self._event(
            jid,
            "journey_checkpoint",
            f"synthetic {kind} checkpoint · {j['archetype_label']} · p={assessment.probability:.3f} · flagged={str(assessment.flagged).lower()}",
        )
        self.vault.add_record(
            jid,
            "journey_checkpoint",
            json.dumps({"synthetic": True, "scenario": kind, "features": sample["features"]}),
            meta={"synthetic": True, "label": "checkpoint signals"},
        )
        self.vault.add_record(
            jid,
            "assessment",
            json.dumps({"synthetic": True, **assessment.to_dict()}),
            meta={"synthetic": True, "label": "contextual assessment"},
        )
        if assessment.flagged:
            self.vault.add_record(jid, "checkin_prompt", json.dumps({"text": assessment.prompt, "synthetic": True}), meta={"synthetic": True})
        return j

    def respond_checkin(self, okay: bool) -> dict:
        j = self.current_journey
        if not j or not j.get("checkin") or j["checkin"]["status"] != "open":
            return {"ok": False, "reason": "no_open_checkin"}
        jid = j["journey_id"]
        if okay:
            j["checkin"]["status"] = "dismissed_ok"
            j["status"] = "closed"
            j["checkin"]["answered_at"] = self.clock.now()
            self._event(jid, "checkin_answered_ok", "user answered 'I'm OK' — no alert sent")
            self.vault.add_record(jid, "checkin_response", json.dumps({"answer": "ok", "synthetic": True}), meta={"synthetic": True})
            return {"ok": True, "status": "dismissed_ok"}
        j["checkin"]["status"] = "help_requested"
        res = self.activate("checkin_help")
        return {"ok": True, "status": "help_requested", "activation": res}

    # ------------------------------------------------------------ activation
    def activate(self, method: str) -> dict:
        if method not in METHOD_INFO:
            raise ValueError(f"unknown activation method: {method}")
        self.access.check("owner", "share_alert")
        cur = self.activation.armed
        if cur is not None and cur.state == "armed":
            inc = self.incidents[cur.incident_id]
            return {
                "incident": inc,
                "armed": cur.to_dict(),
                "decoy": decoy_response(method),
                "remaining_s": self.activation.remaining_s(),
                "already_armed": True,
            }
        ts = self.clock.now()
        inc_id = new_id("inc")
        j = self.current_journey
        inc = {
            "incident_id": inc_id,
            "ref": short_ref(inc_id),
            "opened_at": ts,
            "opened_at_text": iso_local(ts),
            "status": "ARMED",
            "method": method,
            "method_label": METHOD_INFO[method]["label"],
            "grace_s": self.activation.grace_s,
            "location": dict(j["location"]) if j else self._demo_location(),
            "assessment": dict(j["assessment"]) if j else None,
            "journey_id": j["journey_id"] if j else None,
            "message_ids": [],
            "cancelled_at": None,
            "acknowledged_at": None,
            "retention_days": 30,
            "shredded": False,
        }
        self.incidents[inc_id] = inc
        self.incident_order.append(inc_id)
        self.active_incident_id = inc_id
        armed = self.activation.arm(inc_id, method)
        self._event(
            inc_id,
            "activation",
            f"method={method} ({METHOD_INFO[method]['label']}) · silent={str(METHOD_INFO[method]['silent']).lower()} · grace={armed.grace_s:.0f}s",
        )
        self.vault.add_record(
            inc_id,
            "activation",
            json.dumps({"method": method, "grace_s": armed.grace_s, "synthetic": True}),
            meta={"synthetic": True, "label": "activation event"},
        )
        return {
            "incident": inc,
            "armed": armed.to_dict(),
            "decoy": decoy_response(method),
            "remaining_s": self.activation.remaining_s(),
            "already_armed": False,
        }

    def advance(self, seconds: float) -> dict:
        if seconds < 0 or seconds > 3600:
            raise ValueError("seconds must be between 0 and 3600")
        self.clock.advance(seconds)
        return self.tick()

    def tick(self) -> dict:
        dispatched = False
        if self.activation.due():
            self._dispatch()
            dispatched = True
        promoted = self.outbox.poll()
        return {"dispatched": dispatched, "promoted": promoted, "now": iso_local(self.clock.now())}

    def _dispatch(self) -> dict:
        a = self.activation.armed
        inc = self.incidents[a.incident_id]
        ts = self.clock.now()
        self.activation.mark_dispatched()
        disclosures = []
        for r in self.recipients:
            if not r.active or not r.verified:
                continue
            payload = build_payload(r, inc["incident_id"], ts, inc["location"], iso_local(ts))
            ph = payload_hash(payload)
            msg = self.outbox.queue(inc["incident_id"], r.id, r.channel, payload, ph)
            inc["message_ids"].append(msg.message_id)
            disclosures.append(
                {
                    "recipient_id": r.id,
                    "name": r.name,
                    "message_id": msg.message_id,
                    "payload_sha256": ph,
                    "fields": payload["disclosure_fields"],
                }
            )
        self.vault.add_record(
            inc["incident_id"],
            "alert_dispatch",
            json.dumps({"disclosures": disclosures, "synthetic": True}),
            meta={"synthetic": True, "label": "alert disclosure manifest"},
        )
        self._event(
            inc["incident_id"],
            "alert_dispatched",
            f"grace window ended after {a.grace_s:.0f} s · {len(disclosures)} recipient payload(s) queued",
        )
        inc["status"] = "ALERT_DISPATCHED"
        res = self._sync()
        if self.outbox.counts(inc["incident_id"])["pending"] > 0:
            inc["status"] = "ALERT_QUEUED"
        return res

    def _sync(self) -> dict:
        inc_id = self.active_incident_id
        flush_res = self.outbox.flush()
        delivered_times = [m.delivered_at for m in self.outbox.all(inc_id) if m.state == "SENT" and m.delivered_at]
        if delivered_times:
            wait = max(0.0, max(delivered_times) - self.clock.now())
            if wait > 0:
                self.clock.advance(wait)
        promoted = self.outbox.poll()
        if promoted and inc_id:
            receipts = [
                {"message_id": m.message_id, "recipient_id": m.recipient_id, "delivered_at": m.delivered_at}
                for m in self.outbox.all(inc_id)
                if m.state in ("DELIVERED", "ACKNOWLEDGED")
            ]
            self._event(inc_id, "delivery_receipts", f"{promoted} alert(s) delivered")
            self.vault.add_record(
                inc_id,
                "delivery_receipts",
                json.dumps({"receipts": receipts, "synthetic": True}),
                meta={"synthetic": True, "label": "delivery receipts"},
            )
        if inc_id:
            counts = self.outbox.counts(inc_id)
            st = self.incidents[inc_id]["status"]
            if st in ("ALERT_QUEUED", "ALERT_DISPATCHED"):
                self.incidents[inc_id]["status"] = "ALERT_QUEUED" if counts["pending"] > 0 else "ALERT_DISPATCHED"
        return {"flush": flush_res, "promoted": promoted, "counts": self.outbox.counts(inc_id) if inc_id else {}}

    def set_network(self, online: bool) -> dict:
        self.transport.online = bool(online)
        self._event(self.active_incident_id, "network_online" if online else "network_offline", "simulated connectivity change")
        out = {"online": self.transport.online}
        if online:
            out["sync"] = self._sync()
        return out

    def sync(self) -> dict:
        return self._sync()

    def acknowledge(self, message_id: str | None = None, recipient_id: str | None = None) -> dict:
        inc_id = self.active_incident_id
        if inc_id is None:
            return {"ok": False, "reason": "no_incident"}
        msgs = self.outbox.all(inc_id)
        target = None
        if message_id:
            target = next((m for m in msgs if m.message_id == message_id), None)
        elif recipient_id:
            target = next((m for m in msgs if m.recipient_id == recipient_id and m.state in ("SENT", "DELIVERED")), None)
        if target is None:
            return {"ok": False, "reason": "no_deliverable_message"}
        ok = self.outbox.acknowledge(target.message_id)
        if ok:
            inc = self.incidents[inc_id]
            inc["status"] = "ACKNOWLEDGED"
            inc["acknowledged_at"] = self.clock.now()
            self._event(inc_id, "acknowledged", f"{target.recipient_id} acknowledged {target.message_id}")
            self.vault.add_record(
                inc_id,
                "acknowledgement",
                json.dumps({"message_id": target.message_id, "recipient_id": target.recipient_id, "synthetic": True}),
                meta={"synthetic": True},
            )
        return {"ok": ok, "message": target.to_dict()}

    def cancel(self, pin: str) -> dict:
        a = self.activation.armed
        if a is None or a.state == "cancelled":
            return {"ok": False, "reason": "no_active_alert"}
        prev_state = a.state
        ok = self.activation.cancel(pin)
        if not ok:
            return {"ok": False, "reason": "wrong_cancel_pin", "wrong_attempts": self.activation.wrong_cancel_attempts}
        inc = self.incidents[a.incident_id]
        ts = self.clock.now()
        inc["status"] = "CANCELLED_FALSE_ALARM"
        inc["cancelled_at"] = ts
        self._event(a.incident_id, "false_alarm_cancelled", f"cancelled with the user's cancel code (state was {prev_state})")
        self.vault.add_record(
            a.incident_id,
            "cancellation",
            json.dumps({"previous_state": prev_state, "synthetic": True}),
            meta={"synthetic": True},
        )
        notices = 0
        if prev_state == "dispatched":
            for m in self.outbox.all(a.incident_id):
                if m.recipient_id.startswith("rcp_") and m.payload.get("type", "").endswith("possible_distress_alert"):
                    payload = {
                        "type": "witnessseal.cancelled",
                        "incident_ref": inc["ref"],
                        "message": "False alarm — the user cancelled this alert. No action is needed. Thank you for being there.",
                    }
                    self.outbox.queue(a.incident_id, m.recipient_id, m.channel, payload, payload_hash(payload))
                    notices += 1
            self._sync()
        return {"ok": True, "previous_state": prev_state, "cancellation_notices": notices}

    # -------------------------------------------------------------- evidence
    def stage_evidence(self, kind: str, content, meta: dict | None = None) -> dict:
        """Seal one consented/staged record into the vault for the active incident."""
        self.access.check("owner", "seal_evidence")
        inc_id = self.active_incident_id or (self.current_journey["journey_id"] if self.current_journey else "_vault")
        rec = self.vault.add_record(inc_id, kind, content, meta=meta or {"synthetic": True})
        self._event(inc_id, "evidence_sealed", f"kind={kind} · seq={rec['header']['seq']}")
        return {"seq": rec["header"]["seq"], "record_hash": rec["record_hash"]}

    def anchor_now(self, label: str = "checkpoint") -> dict:
        anc = self.vault.anchor(label)
        self._event(self.active_incident_id, "ledger_anchored", f"{anc['anchor_id']} · seq={anc['seq']} · merkle={anc['merkle_root'][:16]}…")
        return anc

    def verify_integrity(self, role: str = "owner") -> dict:
        self.access.check(role, "verify_integrity")
        return self.vault.verify()

    def check_proof(self, seq: int) -> dict:
        p = self.vault.proof_for(seq)
        return {**p, "verified": verify_merkle_proof(p["record_hash"], p["path"], p["root"])}

    def tamper(self, mode: str, seq: int | None = None) -> dict:
        if mode not in dict(TAMPER_MODES):
            raise ValueError(f"unknown tamper mode: {mode}")
        self._last_good = self.vault.snapshot()
        desc = self.vault.tamper(mode, seq)
        v = self.vault.verify()
        self._event(self.active_incident_id, "tamper_simulated", desc)
        return {"mode": mode, "description": desc, "detected": not v["ok"], "verification": v}

    def restore_vault(self) -> dict:
        if self._last_good is None:
            return self.vault.verify()
        self.vault.restore(self._last_good)
        self._last_good = None
        self._event(self.active_incident_id, "vault_restored", "pristine ledger restored after the tamper demonstration")
        return self.vault.verify()

    # -------------------------------------------------------------- retention
    def set_retention(self, days: int, incident_id: str | None = None) -> dict:
        self.access.check("owner", "manage_retention")
        if days not in RETENTION_CHOICES:
            raise ValueError(f"retention must be one of {RETENTION_CHOICES}")
        inc_id = incident_id or self.active_incident_id
        if inc_id is None or inc_id not in self.incidents:
            return {"ok": False, "reason": "no_incident"}
        self.incidents[inc_id]["retention_days"] = int(days)
        self._event(inc_id, "retention_set", f"user chose to keep evidence for {days} days")
        return {"ok": True, "incident_id": inc_id, "retention_days": days}

    def purge_expired(self, now: float | None = None) -> list[dict]:
        """Shred incidents whose user-chosen retention period has passed."""
        now = self.clock.now() if now is None else now
        out = []
        for inc_id in self.incident_order:
            inc = self.incidents[inc_id]
            if inc.get("shredded"):
                continue
            if inc["status"] not in ("CANCELLED_FALSE_ALARM", "CLOSED", "ACKNOWLEDGED", "ALERT_DISPATCHED"):
                continue
            expiry = inc["opened_at"] + inc["retention_days"] * 86400
            if now >= expiry:
                out.append(self.shred_incident(inc_id))
        return out

    def shred_incident(self, incident_id: str) -> dict:
        """Delete an incident's evidence content on the user's retention choice.

        The chain is rebuilt without the shredded records and a tombstone
        record keeps their old hashes so the fact that they existed is still
        verifiable while their content is gone.
        """
        self.access.check("owner", "shred")
        inc = self.incidents[incident_id]
        linked = {incident_id}
        if inc.get("journey_id"):
            linked.add(inc["journey_id"])
        old_hashes = [r["record_hash"] for r in self.vault.records if r["header"]["incident_id"] in linked]
        keep = []
        for i, r in enumerate(self.vault.records):
            if r["header"]["incident_id"] in linked:
                continue
            keep.append((r["header"]["incident_id"], r["header"]["kind"], self.vault.read_record(i + 1), r["header"].get("meta", {}), r["header"]["created_at"]))
        self.vault.records = []
        self.vault.anchors = []
        for inc_id, kind, content, meta, created_at in keep:
            self.vault.add_record(inc_id, kind, content, meta=meta, created_at=created_at)
        tomb = self.vault.add_record(
            incident_id,
            "retention_tombstone",
            json.dumps(
                {
                    "shredded_incident": inc["ref"],
                    "shredded_records": len(old_hashes),
                    "old_record_hashes": old_hashes,
                    "retention_days": inc["retention_days"],
                    "synthetic": True,
                }
            ),
            meta={"synthetic": True, "label": "retention tombstone"},
        )
        self.vault.anchor("after_retention_shred")
        inc["shredded"] = True
        inc["shredded_at"] = self.clock.now()
        inc["status"] = "CLOSED"
        self._event(incident_id, "evidence_shredded", f"{len(old_hashes)} record(s) shredded after {inc['retention_days']} days · tombstone seq={tomb['header']['seq']}")
        return {"incident_id": incident_id, "shredded_records": len(old_hashes), "tombstone_seq": tomb["header"]["seq"]}

    # ------------------------------------------------------------ access ctl
    def check_passphrase(self, text: str) -> bool:
        try:
            mk = derive_master_key(text, self.vault.salt, self.vault.kdf["n"], self.vault.kdf["r"], self.vault.kdf["p"])
            dek = unwrap_key(mk, self.vault.wrapped_dek)
        except (CryptoError, ValueError):
            return False
        return hmac.compare_digest(dek, self.vault.dek)

    def unlock(self, passphrase: str) -> bool:
        if self.access.is_locked():
            raise LockedOut(f"too many attempts — locked for {self.access.lock_remaining_s():.0f} more seconds")
        if self.check_passphrase(passphrase):
            self.access.record_unlock_success()
            self.unlocked = True
            return True
        self.access.record_unlock_failure()
        self.unlocked = False
        return False

    def responder_view(self, recipient_id: str) -> dict:
        """A responder sees only the payload addressed to them (never evidence)."""
        self.access.check("responder", "view_shared_summary")
        inc_id = self.active_incident_id
        msgs = [m for m in self.outbox.all(inc_id) if m.recipient_id == recipient_id]
        return {
            "recipient_id": recipient_id,
            "messages": [
                {
                    "message_id": m.message_id,
                    "state": m.state,
                    "payload": m.payload,
                    "delivered_at": m.delivered_at,
                    "ack_at": m.ack_at,
                }
                for m in msgs
            ],
        }

    def auditor_manifest(self) -> dict:
        """Public verification material only: hashes, key, anchors — no content."""
        self.access.check("auditor", "view_manifest")
        return {
            "public_key": self.vault.public_key_hex,
            "key_fpr": self.vault.key_fpr,
            "n_records": len(self.vault.records),
            "head_hash": self.vault.records[-1]["record_hash"] if self.vault.records else GENESIS_HASH,
            "anchors": [{k: v for k, v in a.items() if k != "signature"} for a in self.vault.anchors],
        }

    def disclosures_preview(self) -> list[dict]:
        inc_id = self.active_incident_id
        if inc_id is None:
            return []
        inc = self.incidents[inc_id]
        return preview_all(self.recipients, inc_id, self.clock.now(), inc["location"], iso_local(self.clock.now()))

    # ---------------------------------------------------------------- report
    def incident_report(self, incident_id: str | None = None) -> dict:
        self.access.check("owner", "export_report")
        inc_id = incident_id or self.active_incident_id
        if inc_id is None or inc_id not in self.incidents:
            raise KeyError("no incident")
        inc = self.incidents[inc_id]
        linked = {inc_id}
        if inc.get("journey_id"):
            linked.add(inc["journey_id"])
        records = [r for r in self.vault.list_records() if r["incident_id"] in linked]
        events = [e for e in self.events if e.get("incident_id") in linked]
        verification = self.vault.verify()
        proof = None
        if records:
            p = self.check_proof(records[0]["seq"])
            proof = {"seq": p["seq"], "root": p["root"], "verified": p["verified"], "path_length": len(p["path"])}
        return build_incident_report(
            incident=inc,
            events=events,
            records=records,
            verification=verification,
            proof=proof,
            access_log=self.access.recent(20),
            generated_at=self.clock.now(),
        )

    def report_markdown(self, incident_id: str | None = None) -> str:
        return report_to_markdown(self.incident_report(incident_id))

    def report_html(self, incident_id: str | None = None) -> str:
        return report_to_html(self.incident_report(incident_id))

    # ----------------------------------------------------------------- state
    def _incident_summary(self, inc_id: str | None) -> dict | None:
        if inc_id is None or inc_id not in self.incidents:
            return None
        inc = dict(self.incidents[inc_id])
        inc["status_label"] = STATUS_LABELS.get(inc["status"], inc["status"])
        inc["ref_"] = inc["ref"]
        return inc

    def state(self) -> dict:
        inc_id = self.active_incident_id
        a = self.activation.armed
        j = self.current_journey
        counts = self.outbox.counts(inc_id) if inc_id else self.outbox.counts()
        ver = self.vault.verify()
        msgs = []
        for m in self.outbox.all(inc_id):
            d = m.to_dict()
            d["delivered_at_text"] = iso_local(m.delivered_at) if m.delivered_at else None
            msgs.append(d)
        recs = self.vault.list_records()
        problems_by_seq = {}
        for p in ver["problems"]:
            problems_by_seq.setdefault(p.get("seq"), []).append(p["code"])
        for r in recs:
            r["created_at_text"] = iso_local(r["created_at"])
            r["ok"] = r["seq"] not in problems_by_seq
            r["problems"] = problems_by_seq.get(r["seq"], [])
        return {
            "now_ts": self.clock.now(),
            "now_text": iso_local(self.clock.now()),
            "grace_s": self.grace_s,
            "journey": j,
            "incident": self._incident_summary(inc_id),
            "armed": a.to_dict() if a else None,
            "remaining_s": self.activation.remaining_s(),
            "activate_due": self.activation.due(),
            "recipients": [r.to_dict() for r in self.recipients],
            "disclosures": self.disclosures_preview(),
            "never_shared": NEVER_SHARED,
            "network": {"online": self.transport.online},
            "outbox": {"counts": counts, "messages": msgs},
            "vault": {
                "n_records": len(recs),
                "n_anchors": len(self.vault.anchors),
                "records": recs,
                "verification": ver,
                "key_fpr": self.vault.key_fpr,
                "public_key": self.vault.public_key_hex,
                "anchors": [{k: v for k, v in anc.items() if k != "signature"} for anc in self.vault.anchors],
            },
            "access": {"log": self.access.recent(14), "locked": self.access.is_locked(), "lock_remaining_s": self.access.lock_remaining_s()},
            "events": [{"n": e["n"], "time": e["time"], "type": e["type"], "detail": e["detail"]} for e in self.events[-25:]],
            "tamper_modes": [{"mode": m, "label": l} for m, l in TAMPER_MODES],
            "retention_choices": list(RETENTION_CHOICES),
            "model": {"version": MODEL_VERSION, "threshold": round(self.model.threshold, 4)},
        }
