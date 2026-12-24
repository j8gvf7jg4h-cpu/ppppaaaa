"""WitnessSeal benchmark: assessment, journeys, tamper detection, offline
recovery, latency and access control.

Run ``python -m witnessseal.cli study`` to write ``out/results.json``,
``out/report.md`` and ``charts/*.png``.  Everything runs on synthetic data.
"""

from __future__ import annotations

import json
import platform
import random
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import numpy as np

from .access import AccessDenied, LockedOut
from .assessment import MODEL_VERSION, DistressModel, binary_metrics, rule_baseline, select_threshold
from .clock import ManualClock
from .crypto import CryptoError, aes_open, aes_seal, generate_signing_key, public_key_bytes, sign, verify_signature
from .engine import TAMPER_MODES, WitnessSeal, get_default_model
from .outbox import Outbox
from .responders import build_payload, default_recipients, find_unauthorised, payload_hash
from .simulator import (
    ARCHETYPE_LABELS,
    DISTRESS_ARCHETYPES,
    NORMAL_ARCHETYPES,
    generate_dataset,
    generate_journeys,
    to_matrix,
)
from .transport import SimulatedTransport
from .util import round_coarse
from .vault import EvidenceVault, verify_merkle_proof

KST = timezone(timedelta(hours=9))
ROOT = Path(__file__).resolve().parent.parent


def _p95(values: list[float]) -> float:
    return float(np.percentile(values, 95)) if values else 0.0


# ------------------------------------------------------------------ assessment
def run_assessment_benchmark(seed: int = 20261224, max_fpr: float = 0.005) -> tuple[dict, DistressModel, dict]:
    ds = generate_dataset(seed=seed)
    model = DistressModel(random_state=seed).fit(ds["train"])
    vx, vy = to_matrix(ds["val"])
    vp = model.clf.predict_proba(model.scaler.transform(vx))[:, 1]
    threshold = select_threshold(vp, vy, max_fpr=max_fpr)
    model.threshold = threshold

    tx, ty = to_matrix(ds["test"])
    tp = model.clf.predict_proba(model.scaler.transform(tx))[:, 1]
    test_metrics = binary_metrics(ty, tp, threshold)
    val_metrics = binary_metrics(vy, vp, threshold)

    base_pred = np.array([rule_baseline(s["features"]) for s in ds["test"]], dtype=float)
    baseline_metrics = binary_metrics(ty, base_pred, 0.5)

    per_distress = {}
    for arch in DISTRESS_ARCHETYPES:
        idx = [i for i, s in enumerate(ds["test"]) if s["archetype"] == arch]
        if idx:
            per_distress[arch] = {
                "label": ARCHETYPE_LABELS[arch],
                "n": len(idx),
                "recall": round(float(np.mean(tp[idx] >= threshold)), 4),
                "mean_probability": round(float(np.mean(tp[idx])), 3),
            }
    per_normal = {}
    for arch in NORMAL_ARCHETYPES:
        idx = [i for i, s in enumerate(ds["test"]) if s["archetype"] == arch]
        if idx:
            per_normal[arch] = {
                "label": ARCHETYPE_LABELS[arch],
                "n": len(idx),
                "prompt_rate": round(float(np.mean(tp[idx] >= threshold)), 4),
                "mean_probability": round(float(np.mean(tp[idx])), 3),
            }

    # stress: multiplicative feature noise + binary flips (a crude distribution shift)
    rng = np.random.default_rng(seed + 99)
    perturbed = []
    cont_idx = [i for i, f in enumerate([k for k in ds["test"][0]["features"]]) if False]  # placeholder, replaced below
    keys = list(ds["test"][0]["features"].keys())
    for s in ds["test"]:
        f = dict(s["features"])
        for k in keys:
            if k in ("is_night", "sudden_stop"):
                if rng.random() < 0.05:
                    f[k] = 1.0 - f[k]
            elif k == "direction_reversals":
                f[k] = max(0.0, round(f[k] * max(0.2, rng.normal(1.0, 0.25))))
            else:
                f[k] = max(0.0, f[k] * max(0.2, rng.normal(1.0, 0.25)))
        perturbed.append({"features": f, "label": s["label"], "archetype": s["archetype"]})
    px, py = to_matrix(perturbed)
    pp = model.clf.predict_proba(model.scaler.transform(px))[:, 1]
    stress_metrics = binary_metrics(py, pp, threshold)

    coefs = model.coefficients()
    out = {
        "model": MODEL_VERSION,
        "model_family": "StandardScaler + LogisticRegression (L2, lbfgs)",
        "features": len(keys),
        "seed": seed,
        "threshold": round(threshold, 4),
        "threshold_rule": f"lowest threshold on the validation split with false-positive rate <= {max_fpr * 100:.1f}%",
        "dataset": {
            "train": len(ds["train"]),
            "validation": len(ds["val"]),
            "test": len(ds["test"]),
            "normal_archetypes": len(NORMAL_ARCHETYPES),
            "distress_archetypes": len(DISTRESS_ARCHETYPES),
            "unit": "one 60-second assessment checkpoint (synthetic)",
        },
        "validation": val_metrics,
        "test": test_metrics,
        "baseline_rule": {
            "definition": "flag if audio_event_score >= 0.6 OR route_deviation_m >= 120 m OR checkin_overdue_s >= 120 s",
            **baseline_metrics,
        },
        "stress_perturbation": {
            "definition": "test features multiplied by log-normal(1, 0.25) noise; is_night / sudden_stop flipped with 5% probability; same threshold",
            **stress_metrics,
        },
        "per_distress_archetype": per_distress,
        "per_normal_archetype": per_normal,
        "coefficients": coefs,
    }
    return out, model, ds


# -------------------------------------------------------------------- journeys
def run_journey_benchmark(model: DistressModel, seed: int = 7, n: int = 200, checkpoints: int = 6) -> dict:
    j = generate_journeys(seed=seed, n_normal=n, n_distress=n, checkpoints=checkpoints)

    def flagged_counts(seq):
        x, _ = to_matrix(seq)
        p = model.clf.predict_proba(model.scaler.transform(x))[:, 1]
        return int(np.sum(p >= model.threshold))

    normal_flags = [flagged_counts(s) for s in j["normal"]]
    distress_flags = [flagged_counts(s) for s in j["distress"]]
    normal_any = float(np.mean([f > 0 for f in normal_flags]))
    distress_any = float(np.mean([f > 0 for f in distress_flags]))
    return {
        "checkpoints_per_journey": checkpoints,
        "normal_journeys": n,
        "distress_journeys": n,
        "normal_journey_prompt_rate": round(normal_any, 4),
        "distress_journey_detection_rate": round(distress_any, 4),
        "mean_prompted_checkpoints_per_normal_journey": round(float(np.mean(normal_flags)), 4),
        "mean_prompted_checkpoints_per_distress_journey": round(float(np.mean(distress_flags)), 4),
        "note": "A journey is 6 checkpoints; a prompt is only a discreet check-in, never an automatic alert.",
    }


# ---------------------------------------------------------------------- tamper
def run_tamper_benchmark(n_records: int = 12, trials: int = 10, seed: int = 20261224) -> dict:
    def make_vault():
        v = EvidenceVault(ManualClock(), "bench-passphrase")
        for i in range(n_records):
            v.add_record("inc_bench", "synthetic_record", f"synthetic evidence record {i+1}".encode(), meta={"synthetic": True})
            if i + 1 in (n_records // 2, n_records):
                v.anchor(f"checkpoint_{i+1}")
        return v

    vault = make_vault()
    pristine_ok = sum(1 for _ in range(20) if vault.verify()["ok"])
    results = {}
    total_detected = 0
    total_trials = 0
    for mode, label in TAMPER_MODES:
        detected = 0
        codes_seen: dict[str, int] = {}
        decrypt_failed = 0
        for t in range(trials):
            snap = vault.snapshot()
            seq = 1 + (t * 3 + 2) % n_records
            vault.tamper(mode, seq=seq)
            ver = vault.verify()
            if not ver["ok"]:
                detected += 1
            for p in ver["problems"]:
                codes_seen[p["code"]] = codes_seen.get(p["code"], 0) + 1
            if mode == "ciphertext_bitflip":
                try:
                    vault.read_record(seq)
                except CryptoError:
                    decrypt_failed += 1
            vault.restore(snap)
        results[mode] = {
            "label": label,
            "trials": trials,
            "detected": detected,
            "detection_rate": round(detected / trials, 4),
            "problem_codes": dict(sorted(codes_seen.items(), key=lambda kv: -kv[1])),
            "decrypt_rejected": decrypt_failed if mode == "ciphertext_bitflip" else None,
        }
        total_detected += detected
        total_trials += trials
    after = vault.verify()
    return {
        "records": n_records,
        "anchors": len(vault.anchors),
        "pristine_verifications": 20,
        "pristine_false_alarms": 20 - pristine_ok,
        "modes": results,
        "total_trials": total_trials,
        "total_detected": total_detected,
        "detection_rate_overall": round(total_detected / total_trials, 4),
        "restored_ok": after["ok"],
        "merkle_inclusion_checks": _merkle_checks(vault),
    }


def _merkle_checks(vault: EvidenceVault, n: int = 25) -> dict:
    hashes = [r["record_hash"] for r in vault.records]
    rng = random.Random(3)
    ok = 0
    for _ in range(n):
        idx = rng.randrange(len(hashes))
        path = vault.proof_for(idx + 1)["path"]
        root = vault.verify()["merkle_root"]
        if verify_merkle_proof(hashes[idx], path, root):
            ok += 1
    return {"checked": n, "verified": ok}


# --------------------------------------------------------------------- offline
def run_offline_benchmark(n_scenarios: int = 200, seed: int = 11) -> dict:
    rng = random.Random(seed)
    success = 0
    total_messages = 0
    duplicates = 0
    lost = 0
    waits = []
    retries = 0
    queued_while_offline_total = 0
    delivered_before_reconnect = 0
    for i in range(n_scenarios):
        clock = ManualClock()
        tr = SimulatedTransport(clock, online=False, base_latency_s=0.9, transient_fail_rate=0.2, seed=rng.randrange(1 << 30))
        ob = Outbox(clock, tr)
        n_msg = rng.randint(1, 5)
        for k in range(n_msg):
            payload = {"type": "witnessseal.possible_distress_alert", "incident_ref": f"WS-{i:03d}", "seq": k}
            ob.queue(f"inc_{i}", f"rcp_{k}", "push (simulated)", payload, payload_hash(payload), message_id=f"msg_{i}_{k}")
        total_messages += n_msg
        # while offline
        ob.flush()
        queued_while_offline_total += len(ob.pending())
        if len(tr.received) > 0:
            delivered_before_reconnect += 1
        outage = rng.uniform(30, 600)
        clock.advance(outage)
        # reconnect
        tr.online = True
        reconnect_at = clock.now()
        ob.flush()
        times = [m.delivered_at for m in ob.all() if m.delivered_at]
        if times:
            clock.advance(max(0.0, max(times) - clock.now()))
        ob.poll()
        states = [m.state for m in ob.all()]
        ack = sum(1 for m in ob.all() if m.state == "DELIVERED")
        # every message delivered exactly once?
        ids = [r["message_id"] for r in tr.delivery_log]
        dup = len(ids) - len(set(ids))
        duplicates += dup
        ok = (ack == n_msg) and (len(ob.pending()) == 0) and dup == 0
        ok = ok and all(m.payload_hash == payload_hash(m.payload) for m in ob.all())
        dedupe_ok = True
        # a duplicate send must not create a second delivery
        if ob.all():
            m0 = ob.all()[0]
            before = len(tr.delivery_log)
            try:
                tr.send({"message_id": m0.message_id, "recipient_id": m0.recipient_id, "channel": m0.channel, "payload": m0.payload})
            except Exception:  # noqa: BLE001
                pass
            if len(tr.delivery_log) != before:
                dedupe_ok = False
        if ok and dedupe_ok:
            success += 1
        else:
            lost += 1
        waits.append(max(times) - reconnect_at if times else 0.0)
        retries += max(0, tr.attempts - n_msg)
    return {
        "scenarios": n_scenarios,
        "messages": total_messages,
        "success": success,
        "success_rate": round(success / n_scenarios, 4),
        "lost_or_failed_scenarios": lost,
        "duplicate_deliveries": duplicates,
        "delivered_before_reconnect_scenarios": delivered_before_reconnect,
        "queued_while_offline": queued_while_offline_total,
        "transient_retries": retries,
        "mean_delivery_wait_after_reconnect_s": round(float(np.mean(waits)), 3),
        "max_delivery_wait_after_reconnect_s": round(float(np.max(waits)), 3),
        "link_loss": "20% transient packet loss on send attempts",
    }


# --------------------------------------------------------------------- latency
def run_latency_benchmark(n_records: int = 200, seed: int = 5) -> dict:
    clock = ManualClock()
    vault = EvidenceVault(clock, "bench-passphrase")
    payload = b"x" * 4096

    # KDF / unlock cost
    kdf_times = []
    from .crypto import derive_master_key

    for _ in range(5):
        t0 = time.perf_counter()
        derive_master_key("bench-passphrase", vault.salt, vault.kdf["n"], vault.kdf["r"], vault.kdf["p"])
        kdf_times.append((time.perf_counter() - t0) * 1000)

    seal_times = []
    for i in range(n_records):
        t0 = time.perf_counter()
        vault.add_record("inc_lat", "synthetic_record", payload, meta={"synthetic": True})
        seal_times.append((time.perf_counter() - t0) * 1000)

    open_times = []
    for i in range(1, 101):
        t0 = time.perf_counter()
        vault.read_record(i)
        open_times.append((time.perf_counter() - t0) * 1000)

    t0 = time.perf_counter()
    ver = vault.verify()
    verify_ms = (time.perf_counter() - t0) * 1000

    from .vault import merkle_root as _mr, merkle_proof as _mp

    hashes = [r["record_hash"] for r in vault.records]
    mr_times = []
    for _ in range(20):
        t0 = time.perf_counter()
        _mr(hashes)
        mr_times.append((time.perf_counter() - t0) * 1000)
    mp_times = []
    for i in range(20):
        t0 = time.perf_counter()
        path = _mp(hashes, (i * 7) % len(hashes))
        verify_merkle_proof(hashes[(i * 7) % len(hashes)], path, _mr(hashes))
        mp_times.append((time.perf_counter() - t0) * 1000)

    key = generate_signing_key()
    pub = key.public_key()
    sig_times = []
    ver_times = []
    data = b"record hash" * 8
    for _ in range(200):
        t0 = time.perf_counter()
        s = sign(key, data)
        sig_times.append((time.perf_counter() - t0) * 1_000_000)
        t0 = time.perf_counter()
        verify_signature(pub, s, data)
        ver_times.append((time.perf_counter() - t0) * 1_000_000)

    aes_seal_t = []
    aes_open_t = []
    k = b"k" * 32
    for _ in range(200):
        t0 = time.perf_counter()
        nonce, ct = aes_seal(k, payload, b"aad")
        aes_seal_t.append((time.perf_counter() - t0) * 1_000_000)
        t0 = time.perf_counter()
        aes_open(k, nonce, ct, b"aad")
        aes_open_t.append((time.perf_counter() - t0) * 1_000_000)

    return {
        "platform": f"Python {sys.version.split()[0]} · {platform.platform()}",
        "note": "Measured on the benchmark machine, not on a phone; absolute numbers will differ on mobile hardware.",
        "kdf_unlock_ms": {"n": 5, "mean": round(float(np.mean(kdf_times)), 2), "p95": round(_p95(kdf_times), 2)},
        "seal_record_4KiB_ms": {"n": n_records, "mean": round(float(np.mean(seal_times)), 3), "p95": round(_p95(seal_times), 3)},
        "open_record_4KiB_ms": {"n": len(open_times), "mean": round(float(np.mean(open_times)), 3), "p95": round(_p95(open_times), 3)},
        "verify_chain_ms": {"records": n_records, "total": round(verify_ms, 2), "per_record": round(verify_ms / n_records, 4), "ok": ver["ok"]},
        "merkle_root_200_ms": {"n": 20, "mean": round(float(np.mean(mr_times)), 3)},
        "merkle_proof_build_and_verify_ms": {"n": 20, "mean": round(float(np.mean(mp_times)), 3)},
        "ed25519_sign_us": {"n": 200, "mean": round(float(np.mean(sig_times)), 2)},
        "ed25519_verify_us": {"n": 200, "mean": round(float(np.mean(ver_times)), 2)},
        "aes_gcm_seal_4KiB_us": {"n": 200, "mean": round(float(np.mean(aes_seal_t)), 2)},
        "aes_gcm_open_4KiB_us": {"n": 200, "mean": round(float(np.mean(aes_open_t)), 2)},
    }


# ---------------------------------------------------------------------- access
def run_access_benchmark() -> dict:
    eng = WitnessSeal(clock=ManualClock(), seed=20261224, model=get_default_model(20261224))
    eng.start_journey("distress")
    eng.activate("duress_pin")
    eng.advance(16)  # grace expires → dispatched to 4 recipients
    inc = eng.incidents[eng.active_incident_id]

    # 1) disclose only to authorised, active, consenting recipients with their scope
    unauthorized_denied = find_unauthorised(eng.recipients, "rcp_stranger")
    responder = eng.responder_view("rcp_sister")
    payload = responder["messages"][0]["payload"]
    exact = inc["location"]
    coarse = payload.get("coarse_location", {})
    dist_m = _haversine_m(exact["lat"], exact["lon"], coarse.get("lat", exact["lat"]), coarse.get("lon", exact["lon"])) if coarse else None
    precision = next(r.location_precision_m for r in eng.recipients if r.id == "rcp_sister")
    payload_ok = (
        "coarse_location" in payload
        and "lat" not in payload
        and "lon" not in payload
        and dist_m is not None
        and dist_m <= precision * 1.5
        and "evidence" not in json.dumps(payload).lower()
    )
    campus_payload = eng.responder_view("rcp_campus")["messages"][0]["payload"]
    campus_has_no_location = "coarse_location" not in campus_payload

    # 2) role permissions
    denied = 0
    allowed = 0
    for role, action in [("responder", "read_evidence"), ("auditor", "read_evidence"), ("responder", "verify_integrity"), ("auditor", "export_report")]:
        try:
            eng.access.check(role, action)
        except AccessDenied:
            denied += 1
    for role, action in [("owner", "read_evidence"), ("owner", "verify_integrity"), ("responder", "view_shared_summary"), ("auditor", "verify_integrity"), ("auditor", "view_manifest")]:
        try:
            eng.access.check(role, action)
            allowed += 1
        except AccessDenied:
            pass

    # 3) wrong passphrase lockout
    wrong = 0
    for _ in range(5):
        if not eng.unlock("wrong-passphrase"):
            wrong += 1
    locked_after_5 = eng.access.is_locked()
    sixth_raised = False
    try:
        eng.unlock("wrong-passphrase")
    except LockedOut:
        sixth_raised = True
    eng.clock.advance(301)
    unlocked_after_wait = eng.unlock("witness-seal-demo-2026")

    # 4) evidence content is not readable through responder / auditor paths
    manifest = eng.auditor_manifest()
    manifest_has_content = any(k in json.dumps(manifest) for k in ("synthetic evidence", "ciphertext", "nonce"))

    log_ver = eng.access.verify_log()
    return {
        "unauthorised_recipient_denied": bool(unauthorized_denied),
        "responder_payload_minimal": bool(payload_ok),
        "responder_coarse_distance_m": round(float(dist_m), 1) if dist_m is not None else None,
        "responder_location_precision_m": precision,
        "campus_payload_without_location": bool(campus_has_no_location),
        "role_checks_denied": denied,
        "role_checks_allowed": allowed,
        "wrong_passphrase_attempts": wrong,
        "locked_after_5_failures": bool(locked_after_5),
        "locked_6th_attempt_raised": bool(sixth_raised),
        "unlocked_after_lock_expiry": bool(unlocked_after_wait),
        "auditor_manifest_contains_no_content": not manifest_has_content,
        "access_log_chain_valid": bool(log_ver["ok"]),
        "access_log_entries": log_ver["entries"],
    }


def _haversine_m(lat1, lon1, lat2, lon2) -> float:
    import math

    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


# ------------------------------------------------------------------------ run
def run_all(out_dir: str | Path | None = None, seed: int = 20261224, quiet: bool = False) -> dict:
    out_dir = Path(out_dir) if out_dir else ROOT / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    assessment, model, _ds = run_assessment_benchmark(seed=seed)
    journeys = run_journey_benchmark(model)
    tamper = run_tamper_benchmark(seed=seed)
    offline = run_offline_benchmark()
    latency = run_latency_benchmark()
    access = run_access_benchmark()
    results = {
        "generated_at": datetime.now(KST).isoformat(timespec="seconds"),
        "project": "WitnessSeal 1.0.0",
        "problem_statement": "PS-05 Intelligent Women Safety, Threat Detection and Emergency Evidence Preservation System",
        "evidence_kind": "all data synthetic; no real recordings, people, locations or emergency services",
        "assessment": assessment,
        "journeys": journeys,
        "tamper": tamper,
        "offline": offline,
        "latency": latency,
        "access": access,
    }
    (out_dir / "results.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "report.md").write_text(render_report_md(results), encoding="utf-8")
    try:
        from .charts import make_all_charts

        make_all_charts(results, out_dir.parent / "charts")
    except Exception as exc:  # pragma: no cover - chart failure must not hide results
        if not quiet:
            print("chart generation failed:", exc)
    if not quiet:
        print("wrote", out_dir / "results.json")
        print("wrote", out_dir / "report.md")
    return results


def render_report_md(r: dict) -> str:
    a, j, t, o, l, ac = r["assessment"], r["journeys"], r["tamper"], r["offline"], r["latency"], r["access"]
    tm = a["test"]
    bl = a["baseline_rule"]
    lines = [
        "# WitnessSeal benchmark report",
        "",
        f"Generated: {r['generated_at']} · model `{a['model']}` · seed {a['seed']}",
        "",
        "All data in this report are synthetic, produced by `witnessseal/simulator.py`.",
        "",
        "## 1. Contextual distress assessment (held-out test split)",
        "",
        f"Threshold **{a['threshold']}** ({a['threshold_rule']}).",
        "",
        "| Metric | Contextual model | Rule baseline |",
        "|---|---|---|",
        f"| Precision | {tm['precision']:.4f} | {bl['precision']:.4f} |",
        f"| Recall | {tm['recall']:.4f} | {bl['recall']:.4f} |",
        f"| F1 | {tm['f1']:.4f} | {bl['f1']:.4f} |",
        f"| Accuracy | {tm['accuracy']:.4f} | {bl['accuracy']:.4f} |",
        f"| False-positive rate | {tm['false_positive_rate']:.4f} | {bl['false_positive_rate']:.4f} |",
        f"| ROC AUC | {tm['roc_auc']:.4f} | {bl['roc_auc']:.4f} |",
        f"| TP / FP / TN / FN | {tm['tp']} / {tm['fp']} / {tm['tn']} / {tm['fn']} | {bl['tp']} / {bl['fp']} / {bl['tn']} / {bl['fn']} |",
        "",
        f"Stress perturbation (25 % multiplicative noise, 5 % binary flips, same threshold): precision {a['stress_perturbation']['precision']:.4f}, recall {a['stress_perturbation']['recall']:.4f}, FPR {a['stress_perturbation']['false_positive_rate']:.4f}.",
        "",
        "### Recall by simulated distress archetype",
        "",
        "| Archetype | n | Recall |",
        "|---|---|---|",
    ]
    for arch, d in a["per_distress_archetype"].items():
        lines.append(f"| {d['label']} | {d['n']} | {d['recall']:.4f} |")
    lines += ["", "### Prompt rate on normal-life hard cases", "", "| Normal archetype | n | Prompt rate |", "|---|---|---|"]
    for arch, d in a["per_normal_archetype"].items():
        lines.append(f"| {d['label']} | {d['n']} | {d['prompt_rate']:.4f} |")
    lines += [
        "",
        "## 2. Journey-level results (6 checkpoints per journey)",
        "",
        f"- Normal journeys with at least one check-in prompt: **{j['normal_journey_prompt_rate']:.2%}** (mean prompted checkpoints {j['mean_prompted_checkpoints_per_normal_journey']:.2f} of {j['checkpoints_per_journey']})",
        f"- Distress journeys with at least one prompt: **{j['distress_journey_detection_rate']:.2%}**",
        "",
        "## 3. Tamper detection (9 attack types × 10 trials)",
        "",
        "| Attack | Detected | Rate | Main problem codes |",
        "|---|---|---|---|",
    ]
    for mode, d in t["modes"].items():
        codes = ", ".join(list(d["problem_codes"].keys())[:3])
        lines.append(f"| {d['label']} | {d['detected']}/{d['trials']} | {d['detection_rate']:.0%} | {codes} |")
    lines += [
        "",
        f"Overall **{t['total_detected']}/{t['total_trials']} ({t['detection_rate_overall']:.1%})**; pristine verifications: {t['pristine_verifications']} with {t['pristine_false_alarms']} false alarms; Merkle inclusion checks {t['merkle_inclusion_checks']['verified']}/{t['merkle_inclusion_checks']['checked']} verified; restored ledger valid: {t['restored_ok']}.",
        "",
        "## 4. Offline queue & recovery",
        "",
        f"- Scenarios: {o['scenarios']} ({o['messages']} messages), link loss {o['link_loss']}",
        f"- Recovery success: **{o['success']}/{o['scenarios']} ({o['success_rate']:.1%})**; duplicate deliveries {o['duplicate_deliveries']}; delivered before reconnect {o['delivered_before_reconnect_scenarios']}",
        f"- Mean wait after reconnect: {o['mean_delivery_wait_after_reconnect_s']} s (max {o['max_delivery_wait_after_reconnect_s']} s); transient retries {o['transient_retries']}",
        "",
        "## 5. Latency (measured, not estimated)",
        "",
        "| Operation | n | Mean | p95 |",
        "|---|---|---|---|",
        f"| Passphrase → master key (scrypt, 16 MiB) | {l['kdf_unlock_ms']['n']} | {l['kdf_unlock_ms']['mean']} ms | {l['kdf_unlock_ms']['p95']} ms |",
        f"| Seal one 4 KiB record (AES-GCM + SHA-256 + Ed25519) | {l['seal_record_4KiB_ms']['n']} | {l['seal_record_4KiB_ms']['mean']} ms | {l['seal_record_4KiB_ms']['p95']} ms |",
        f"| Open one 4 KiB record | {l['open_record_4KiB_ms']['n']} | {l['open_record_4KiB_ms']['mean']} ms | {l['open_record_4KiB_ms']['p95']} ms |",
        f"| Verify a {l['verify_chain_ms']['records']}-record chain + anchors | 1 | {l['verify_chain_ms']['total']} ms total ({l['verify_chain_ms']['per_record']} ms/record) | — |",
        f"| Merkle root of 200 records | {l['merkle_root_200_ms']['n']} | {l['merkle_root_200_ms']['mean']} ms | — |",
        f"| Merkle proof build + verify | {l['merkle_proof_build_and_verify_ms']['n']} | {l['merkle_proof_build_and_verify_ms']['mean']} ms | — |",
        f"| Ed25519 sign | {l['ed25519_sign_us']['n']} | {l['ed25519_sign_us']['mean']} µs | — |",
        f"| Ed25519 verify | {l['ed25519_verify_us']['n']} | {l['ed25519_verify_us']['mean']} µs | — |",
        f"| AES-GCM seal 4 KiB | {l['aes_gcm_seal_4KiB_us']['n']} | {l['aes_gcm_seal_4KiB_us']['mean']} µs | — |",
        f"| AES-GCM open 4 KiB | {l['aes_gcm_open_4KiB_us']['n']} | {l['aes_gcm_open_4KiB_us']['mean']} µs | — |",
        "",
        f"Platform: {l['platform']}. {l['note']}",
        "",
        "## 6. Privacy and access control",
        "",
        f"- Unauthorised recipient rejected: {ac['unauthorised_recipient_denied']}; responder payload minimal (no exact position): {ac['responder_payload_minimal']} (coarse point {ac['responder_coarse_distance_m']} m from exact, grid {ac['responder_location_precision_m']} m)",
        f"- Campus desk payload carries no location: {ac['campus_payload_without_location']}",
        f"- Role checks denied: {ac['role_checks_denied']}, allowed: {ac['role_checks_allowed']}",
        f"- Lockout: {ac['wrong_passphrase_attempts']} wrong attempts → locked: {ac['locked_after_5_failures']}, 6th attempt raised LockedOut: {ac['locked_6th_attempt_raised']}, unlocked after expiry: {ac['unlocked_after_lock_expiry']}",
        f"- Auditor manifest contains no content: {ac['auditor_manifest_contains_no_content']}; access-log chain valid: {ac['access_log_chain_valid']} ({ac['access_log_entries']} entries)",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    run_all()
