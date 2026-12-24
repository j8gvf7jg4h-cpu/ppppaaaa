# WitnessSeal — scripted demo (synthetic data only)

Clock starts at 2026-12-24 11:00:00 KST. Model version witnessseal-ctx-lr-v1 · threshold 0.176.

[1] Normal checkpoint (Normal commute): p=0.000 → flagged=False. No prompt, nothing recorded as an incident.

[2] Simulated distress checkpoint (Simulated isolated night stop): p=1.000 → flagged=True.
    Discreet check-in prompt shown: “WitnessSeal: possible distress signals — a quick check-in is suggested. This is a prompt, not a conclusion of wrongdoing, and nothing has been sent.”
    Main contributing signals: Stationary period (+5.719), Route deviation (+3.481), Share of window stationary (+1.963)
    User answers “I'm OK” → prompt status 'dismissed_ok', no alert sent, outbox messages: 0.

[3] Duress PIN at the lock screen: screen shows “Incorrect PIN. Try again.” (decoy); alert armed silently for 15 s.
    Cancel with a wrong code → ok=False (wrong attempts 1); alert still armed, remaining 10 s.
    Cancel with the user's code → ok=True, previous state armed, cancellation notices 0; incident status: CANCELLED_FALSE_ALARM.
    Nothing left the device — outbox counts: {"total": 0, "pending": 0}.

[4] Triple-tap (silent gesture) armed. Grace window 15 s.
    After 5 s: remaining 10 s; dispatched=False.
    Grace window ends → dispatched=True → status: ALERT_DISPATCHED. Outbox: {"QUEUED": 0, "SENT": 0, "DELIVERED": 4, "ACKNOWLEDGED": 0, "FAILED": 0, "total": 4, "pending": 0}
    · rcp_flatmate   DELIVERED  delivered 2026-12-24 11:00:21 KST
    · rcp_sister     DELIVERED  delivered 2026-12-24 11:00:21 KST
    · rcp_campus     DELIVERED  delivered 2026-12-24 11:00:22 KST
    · rcp_neighbour  DELIVERED  delivered 2026-12-24 11:00:21 KST
    rcp_sister acknowledges → ok=True, incident status: ACKNOWLEDGED.
    Example payload (campus desk, alert only): {"type": "witnessseal.possible_distress_alert", "incident_ref": "WS-68E3A4", "message": "Possible distress signal from a WitnessSeal user who asked for help. Please check on them. This is a request to check in, not a confirmed emergency.", "requested_action": "Try to reach the person and check that they are safe.", "disclosed_at": "2026-12-24 11:00:21 KST", "disclosure_fields": ["alert", "incident_ref", "time"], "privacy_notice": "You receive this because you are on the user's authorised list. Please do not forward."}

[5] Safe phrase armed while OFFLINE. Grace expires → status: ALERT_QUEUED, queued 4 of 4, delivered 0.
    Two minutes later, still offline: pending 4 (shown as pending delivery; nothing lost).
    Reconnect → sync: delivered 4, acknowledged 0, pending 0; status: ALERT_DISPATCHED.

[6] Evidence vault: 26 sealed records, 1 signed checkpoints; chain valid=True; head 1478d1fc286fc63ede7b…; Merkle root e46501b2bd6fbdf8e5c0…
    Merkle inclusion proof for record 1: verified=True (5 sibling hashes).

[7] Tamper simulation — an attacker with file access but no keys:
    · Flip a ciphertext bit              detected=True  [payload_hash_mismatch, record_hash_mismatch]
    · Edit a timestamp                   detected=True  [record_hash_mismatch]
    · Edit public metadata               detected=True  [record_hash_mismatch]
    · Forge / re-sign with a rogue key   detected=True  [signature_invalid]
    · Edit and recompute the hash        detected=True  [signature_invalid, chain_break, anchor_merkle_mismatch]
    · Delete a record                    detected=True  [seq_mismatch, chain_break, seq_mismatch]
    · Reorder records                    detected=True  [seq_mismatch, chain_break, seq_mismatch]
    · Truncate the ledger tail           detected=True  [ledger_truncated]
    · Replay an old valid record         detected=True  [seq_mismatch, chain_break, anchor_head_mismatch]
    After restoring the pristine ledger: valid=True.

[8] Vault written to out/demo_vault: encrypted payloads only, plaintext leak=False.
    Reopened with the owner passphrase → records 26, verify ok=True.
    Reopen with a wrong passphrase: refused (AES-GCM authentication failed).

[9] Access control:
    Responder (rcp_sister) sees 1 message(s); fields: ['alert', 'coarse_location', 'incident_ref', 'time']; no evidence content.
    responder:read_evidence → DENIED
    auditor:read_evidence → DENIED
    responder:verify_integrity → DENIED
    Auditor manifest: 26 record hashes, public key 3759e2e04ee22c37…, no content.
    Five wrong passphrases → locked=True; sixth attempt → LockedOut raised; after lock expiry, correct passphrase → True.
    Access log chain valid=True (12 entries).

[10] Incident report exported: out/incident_report.md (5469 chars) and out/incident_report.html (10526 chars) — chronology, sealed records, integrity proof, disclaimer.

[11] Retention choice 7 days → after 8 days, 1 incident(s) shredded: [('inc_8d5884eeab01', 8, 19)]
    Ledger after shredding: 19 records, valid=True (tombstone keeps old hashes).

Demo complete. All data synthetic — no real person, device, network or emergency service was involved.
