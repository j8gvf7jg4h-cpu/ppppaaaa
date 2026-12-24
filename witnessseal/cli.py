"""WitnessSeal command line: scripted demo, vault verification, benchmark, demo server."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .access import AccessDenied, LockedOut
from .clock import ManualClock
from .engine import (
    DEFAULT_CANCEL_PIN,
    DEFAULT_DURESS_PIN,
    DEFAULT_PASSPHRASE,
    TAMPER_MODES,
    WitnessSeal,
)
from .util import iso_local
from .vault import EvidenceVault

ROOT = Path(__file__).resolve().parent.parent


def _audio_stub() -> bytes:
    header = b"WITNESSSEAL-SYNTHETIC-AUDIO-PLACEHOLDER v1|not a real recording|consented synthetic input|"
    body = bytes((i * 37 + 11) % 251 for i in range(512))
    return header + body


def cmd_demo(args) -> int:
    out_dir = Path(args.out or (ROOT / "out"))
    out_dir.mkdir(parents=True, exist_ok=True)
    clock = ManualClock()
    e = WitnessSeal(clock=clock, seed=20261224)
    lines: list[str] = []

    def say(text: str = "") -> None:
        print(text)
        lines.append(text)

    say("# WitnessSeal — scripted demo (synthetic data only)")
    say()
    say(f"Clock starts at {iso_local(clock.now())}. Model version {e.state()['model']['version']} · threshold {e.model.threshold:.3f}.")
    say()

    # 1 · normal journey
    j = e.start_journey("normal")
    a = j["assessment"]
    say(f"[1] Normal checkpoint ({j['archetype_label']}): p={a['probability']:.3f} → flagged={a['flagged']}. No prompt, nothing recorded as an incident.")
    say()

    # 2 · simulated distress journey → check-in prompt → user says OK
    j = e.start_journey("distress")
    a = j["assessment"]
    say(f"[2] Simulated distress checkpoint ({j['archetype_label']}): p={a['probability']:.3f} → flagged={a['flagged']}.")
    say(f"    Discreet check-in prompt shown: “{a['prompt']}”")
    say(f"    Main contributing signals: {', '.join(t['label'] + ' (+' + str(t['contribution']) + ')' for t in a['top_signals'])}")
    r = e.respond_checkin(True)
    say(f"    User answers “I'm OK” → prompt status '{r['status']}', no alert sent, outbox messages: {e.outbox.counts()['total']}.")
    say()

    # 3 · duress PIN → decoy screen → wrong cancel code → correct cancel code (false alarm)
    e.start_journey("distress")
    act = e.activate("duress_pin")
    say(f"[3] Duress PIN at the lock screen: screen shows “{act['decoy']['message']}” (decoy); alert armed silently for {act['remaining_s']:.0f} s.")
    e.advance(5)
    wrong = e.cancel("0000")
    say(f"    Cancel with a wrong code → ok={wrong['ok']} (wrong attempts {wrong.get('wrong_attempts')}); alert still armed, remaining {e.activation.remaining_s():.0f} s.")
    good = e.cancel(DEFAULT_CANCEL_PIN)
    inc = e.incidents[e.active_incident_id]
    say(f"    Cancel with the user's code → ok={good['ok']}, previous state {good.get('previous_state')}, cancellation notices {good.get('cancellation_notices')}; incident status: {inc['status']}.")
    say("    Nothing left the device — outbox counts: " + json.dumps({k: v for k, v in e.outbox.counts(inc['incident_id']).items() if k in ('total', 'pending')}) + ".")
    say()

    # 4 · triple-tap → grace expires → 4 recipients → ack
    e.start_journey("distress")
    e.activate("triple_tap")
    say("[4] Triple-tap (silent gesture) armed. Grace window 15 s.")
    t5 = e.advance(5)
    say(f"    After 5 s: remaining {e.activation.remaining_s():.0f} s; dispatched={t5['dispatched']}.")
    t11 = e.advance(11)
    inc = e.incidents[e.active_incident_id]
    say(f"    Grace window ends → dispatched={t11['dispatched']} → status: {inc['status']}. Outbox: {json.dumps(e.outbox.counts(inc['incident_id']))}")
    for m in e.outbox.all(inc['incident_id']):
        say(f"    · {m.recipient_id:<14} {m.state:<10} delivered {iso_local(m.delivered_at)}")
    ack = e.acknowledge(recipient_id="rcp_sister")
    say(f"    rcp_sister acknowledges → ok={ack['ok']}, incident status: {e.incidents[inc['incident_id']]['status']}.")
    pay = e.responder_view("rcp_campus")["messages"][0]["payload"]
    say(f"    Example payload (campus desk, alert only): {json.dumps(pay)}")
    say()

    # 5 · offline outage → queue → reconnect → sync
    e.start_journey("distress")
    e.set_network(False)
    e.activate("safe_phrase")
    e.advance(16)
    inc = e.incidents[e.active_incident_id]
    c = e.outbox.counts(inc['incident_id'])
    say(f"[5] Safe phrase armed while OFFLINE. Grace expires → status: {inc['status']}, queued {c['pending']} of {c['total']}, delivered {c['DELIVERED']}.")
    e.advance(120)
    c = e.outbox.counts(inc['incident_id'])
    say(f"    Two minutes later, still offline: pending {c['pending']} (shown as pending delivery; nothing lost).")
    e.set_network(True)
    c = e.outbox.counts(inc['incident_id'])
    say(f"    Reconnect → sync: delivered {c['DELIVERED']}, acknowledged {c['ACKNOWLEDGED']}, pending {c['pending']}; status: {inc['status']}.")
    say()

    # 6 · evidence sealing + anchor + verify + Merkle proof
    e.stage_evidence("audio_stub", _audio_stub(), meta={"synthetic": True, "label": "audio stub (synthetic placeholder)"})
    e.stage_evidence("witness_note", "Pre-staged note (synthetic): if this record is opened, contact my two trusted contacts and keep this chronology intact.")
    anc = e.anchor_now("cli demo checkpoint")
    ver = e.verify_integrity()
    say(f"[6] Evidence vault: {ver['n_records']} sealed records, {ver['n_anchors']} signed checkpoints; chain valid={ver['ok']}; head {ver['head_hash'][:20]}…; Merkle root {ver['merkle_root'][:20]}…")
    proof = e.check_proof(1)
    say(f"    Merkle inclusion proof for record 1: verified={proof['verified']} ({len(proof['path'])} sibling hashes).")
    say()

    # 7 · tamper battery
    say("[7] Tamper simulation — an attacker with file access but no keys:")
    for mode, label in TAMPER_MODES:
        t = e.tamper(mode)
        codes = ", ".join(p["code"] for p in t["verification"]["problems"][:3])
        say(f"    · {label:<34} detected={t['detected']}  [{codes}]")
        e.restore_vault()
    ver = e.vault.verify()
    say(f"    After restoring the pristine ledger: valid={ver['ok']}.")
    say()

    # 8 · encrypted vault on disk + reopen with passphrase
    vault_dir = out_dir / "demo_vault"
    e.vault.to_disk(vault_dir)
    raw_records = (vault_dir / "records.jsonl").read_text(encoding="utf-8")
    raw_meta = (vault_dir / "vault_meta.json").read_text(encoding="utf-8")
    plain_leak = ("WITNESSSEAL-SYNTHETIC-AUDIO" in raw_records) or ("consented synthetic input" in raw_records) or ("Pre-staged note" in raw_records) or ("WITNESSSEAL-SYNTHETIC-AUDIO" in raw_meta)
    reopened = EvidenceVault.open_from_disk(vault_dir, DEFAULT_PASSPHRASE)
    say(f"[8] Vault written to {vault_dir.relative_to(ROOT) if vault_dir.is_relative_to(ROOT) else vault_dir}: encrypted payloads only, plaintext leak={plain_leak}.")
    say(f"    Reopened with the owner passphrase → records {len(reopened.records)}, verify ok={reopened.verify()['ok']}.")
    try:
        EvidenceVault.open_from_disk(vault_dir, "wrong-passphrase")
        say("    Reopen with a wrong passphrase: unexpectedly succeeded")
    except Exception:  # noqa: BLE001
        say("    Reopen with a wrong passphrase: refused (AES-GCM authentication failed).")
    say()

    # 9 · access control
    say("[9] Access control:")
    rv = e.responder_view("rcp_sister")
    say(f"    Responder (rcp_sister) sees {len(rv['messages'])} message(s); fields: {rv['messages'][0]['payload']['disclosure_fields']}; no evidence content.")
    for role, action in [("responder", "read_evidence"), ("auditor", "read_evidence"), ("responder", "verify_integrity")]:
        try:
            e.access.check(role, action)
            say(f"    {role}:{action} → allowed (unexpected)")
        except AccessDenied:
            say(f"    {role}:{action} → DENIED")
    man = e.auditor_manifest()
    say(f"    Auditor manifest: {man['n_records']} record hashes, public key {man['public_key'][:16]}…, no content.")
    e2 = WitnessSeal(clock=ManualClock(), seed=7)
    for _ in range(5):
        e2.unlock("wrong")
    locked = e2.access.is_locked()
    try:
        e2.unlock("wrong")
        sixth = "not locked"
    except LockedOut:
        sixth = "LockedOut raised"
    e2.clock.advance(301)
    ok_after = e2.unlock(DEFAULT_PASSPHRASE)
    say(f"    Five wrong passphrases → locked={locked}; sixth attempt → {sixth}; after lock expiry, correct passphrase → {ok_after}.")
    say(f"    Access log chain valid={e.access.verify_log()['ok']} ({len(e.access.log)} entries).")
    say()

    # 10 · incident report
    md = e.report_markdown()
    html = e.report_html()
    (out_dir / "incident_report.md").write_text(md, encoding="utf-8")
    (out_dir / "incident_report.html").write_text(html, encoding="utf-8")
    say(f"[10] Incident report exported: out/incident_report.md ({len(md)} chars) and out/incident_report.html ({len(html)} chars) — chronology, sealed records, integrity proof, disclaimer.")
    say()

    # 11 · retention
    e.set_retention(7)
    e.clock.advance(8 * 86400)
    purged = e.purge_expired()
    say(f"[11] Retention choice 7 days → after 8 days, {len(purged)} incident(s) shredded: {[(p['incident_id'], p['shredded_records'], p['tombstone_seq']) for p in purged]}")
    ver = e.vault.verify()
    say(f"    Ledger after shredding: {ver['n_records']} records, valid={ver['ok']} (tombstone keeps old hashes).")
    say()
    say("Demo complete. All data synthetic — no real person, device, network or emergency service was involved.")

    (out_dir / "demo_transcript.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


def cmd_verify(args) -> int:
    vault = EvidenceVault.open_from_disk(args.vault_dir, args.passphrase)
    ver = vault.verify()
    print(json.dumps({"ok": ver["ok"], "n_records": ver["n_records"], "n_anchors": ver["n_anchors"], "head_hash": ver["head_hash"], "merkle_root": ver["merkle_root"], "n_problems": ver["n_problems"], "problems": ver["problems"][:10]}, indent=1, ensure_ascii=False))
    return 0 if ver["ok"] else 1


def cmd_study(args) -> int:
    from .study import run_all

    run_all(out_dir=args.out)
    return 0


def cmd_serve(args) -> int:
    from .web import create_app

    app = create_app()
    app.run(host=args.host, port=args.port, debug=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="witnessseal", description="WitnessSeal: discreet personal safety with a tamper-evident evidence seal")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("demo", help="run the scripted synthetic demo")
    d.add_argument("--out", default=None)
    d.set_defaults(func=cmd_demo)

    v = sub.add_parser("verify", help="verify a vault directory on disk")
    v.add_argument("vault_dir")
    v.add_argument("--passphrase", default=DEFAULT_PASSPHRASE)
    v.set_defaults(func=cmd_verify)

    s = sub.add_parser("study", help="run the benchmark and write out/ + charts/")
    s.add_argument("--out", default=None)
    s.set_defaults(func=cmd_study)

    srv = sub.add_parser("serve", help="run the local demo dashboard (Flask)")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8050)
    srv.set_defaults(func=cmd_serve)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
