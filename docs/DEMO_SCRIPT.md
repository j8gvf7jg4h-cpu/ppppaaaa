# WitnessSeal — Demo Script

Everything shown is synthetic. No real person, phone, network or emergency service is contacted.

Two ways to run the same demo:

* **Dashboard:** `python3 -m witnessseal.cli serve --port 8050` → http://127.0.0.1:8050
* **CLI:** `python3 -m witnessseal.cli demo` (prints the transcript, writes `out/demo_transcript.md`)

Screenshots in `docs/screenshots/` were captured by `scripts/screenshot_demo.py` clicking the real dashboard.

---

## Part A — A normal journey (no prompt)

1. Dashboard: press **▶ Start normal journey**.
2. The journey card shows the synthetic signals (route deviation, stationary period, …) and
   *Contextual distress probability* below the threshold with the banner **"No distress signal. Nothing is
   suggested and nothing is sent."**
3. Point out: no incident exists, the outbox is empty, nothing has left the device.

*CLI equivalent:* `[1] Normal checkpoint (Normal commute): p=0.000 → flagged=False.`

![normal journey](screenshots/02_normal_journey.png)

## Part B — A simulated distress checkpoint → a question, not an alarm

1. Press **▶ Start simulated distress journey**.
2. The assessment shows a high probability, the **main contributing signals** (e.g. stationary period, route
   deviation, share of window stationary) and the prompt:
   *"possible distress signals — a quick check-in is suggested. This is a prompt, not a conclusion of
   wrongdoing, and nothing has been sent."*
3. Under **Discreet check-in** press **I'm OK — close the prompt**.
4. The banner says *"You answered 'I'm OK'. No alert was sent."* Check the header: still **No incident yet**,
   Outbox 0.

*CLI:* `[2] … flagged=True. … User answers "I'm OK" → prompt status 'dismissed_ok', no alert sent, outbox messages: 0.`

![distress checkpoint and check-in prompt](screenshots/03_distress_checkin_prompt.png)

## Part C — Duress PIN, decoy screen, and cancelling a false alarm

1. Press **Duress PIN at lock screen**.
2. The phone mock shows **"Incorrect PIN. Try again."** — the ordinary mistyped-PIN screen. The banner explains
   the alert was armed silently; the grace window counts down from 15 s.
3. Type a wrong cancel code (e.g. `0000`) and press **Cancel alarm** → *"Wrong cancel code — the alert is still
   armed"*.
4. Type the demo cancel code `7315` and press **Cancel alarm** → *"Cancelled. Nothing had left the device — no
   message was sent."* The header chip shows the incident as **Cancelled — false alarm**; the outbox is empty.

*CLI:* `[3] Duress PIN … "Incorrect PIN. Try again." (decoy) … cancel wrong → ok=False … cancel with the user's
code → ok=True, cancellation notices 0; incident status: CANCELLED_FALSE_ALARM.`

![duress PIN decoy and armed](screenshots/04_duress_pin_decoy_armed.png)
![false alarm cancelled](screenshots/05_false_alarm_cancelled.png)

## Part D — Triple-tap → grace expires → minimum disclosure → delivery → acknowledgement

1. Press **▶ Start simulated distress journey** again (or keep the current one).
2. Press **Triple-tap (silent gesture)**. The phone mock stays **Screen off**; the banner says *"Armed via
   Triple-tap (silent gesture) — alert leaves in 15 s unless cancelled"*.
3. Press **Let the grace window run out (advance 16 s)**.
4. Under **Authorised recipients & minimum disclosure** read the payload preview for each contact:
   * Contact A — flatmate: alert + coarse location on a 500 m grid + time.
   * Contact B — sister: alert + coarse location on a 250 m grid + time.
   * Contact C — campus on-call desk: alert + time only — **no location**.
   * Contact D — neighbour: alert + coarse location on a 1000 m grid, no time.
   Read the **Never shared** list aloud: exact track or home address, evidence content, keys, other people's
   names, the contact list, any claim that an offence occurred.
5. Under **Connectivity & delivery status** all four messages show **DELIVERED** with times; the header shows
   **Alert dispatched**.
6. Press **Simulate recipient acknowledgement** for Contact B → the message shows **ACKNOWLEDGED** and the
   incident becomes **Acknowledged by a recipient**.

*CLI:* `[4] Triple-tap … Grace window ends → dispatched=True … 4 recipients DELIVERED … rcp_sister acknowledges →
status ACKNOWLEDGED` and prints the campus desk payload (no location).

![dispatched and delivered](screenshots/06_dispatched_delivered.png)
![acknowledged](screenshots/07_acknowledged.png)

## Part E — Connectivity outage and recovery

1. Press **Go offline (simulate outage)** — header chip turns red **Network: OFFLINE**.
2. Press **▶ Start simulated distress journey**, then **Safe phrase (simulated on-device)**, then **Let the
   grace window run out**.
3. The outbox banner shows **"4 message(s) pending delivery — queued locally in encrypted form while offline;
   nothing is lost."** Each message is **QUEUED**. The incident chip shows **Alert queued (offline) — pending
   delivery**.
4. Press **Reconnect (go online & sync)** → the queue drains: 4 **DELIVERED**, 0 pending; the incident becomes
   **Alert dispatched**.
5. Note: Syncing again does not duplicate anything (delivery is idempotent by message ID).

*CLI:* `[5] Safe phrase armed while OFFLINE … queued 4 of 4, delivered 0 … Two minutes later, still offline:
pending 4 … Reconnect → sync: delivered 4 … pending 0.`

![offline pending](screenshots/08_offline_queued_pending.png)
![reconnected synced](screenshots/09_reconnected_synced.png)

## Part F — Evidence vault: seal, verify, tamper, restore

1. Press **Stage a synthetic audio stub** and **Stage a witness note** → two new records appear (seq, kind, time,
   hash prefix, ✓ verified).
2. Press **Sign checkpoint (anchor)** → the banner shows the number of signed checkpoints and the Merkle root.
3. Press **Verify integrity** → green banner **"✓ Integrity verified — N records · M signed checkpoint(s)"**.
4. Now act as an attacker with file access but no keys. Press **Flip a ciphertext bit**:
   * red banner **"✗ Tamper detected"** listing the problems (`payload_hash_mismatch`, `record_hash_mismatch`)
     for the exact record;
   * the tamper result line says **"Tamper detected ✓ — Flipped one bit in the ciphertext of record N → …"**;
   * the table row for that record is marked **✗** while the others stay ✓.
5. Try the other buttons: *Edit a timestamp*, *Edit public metadata*, *Forge / re-sign with a rogue key*,
   *Edit and recompute the hash*, *Delete a record*, *Reorder records*, *Truncate the ledger tail*, *Replay an
   old valid record* — each is detected and names the failed check.
6. Press **Restore pristine vault** → green again.

*CLI:* `[7]` prints all nine modes with `detected=True` and the problem codes, then `After restoring the
pristine ledger: valid=True.` The CLI also writes the vault to `out/demo_vault` and reopens it with the
passphrase (ciphertext only on disk, a wrong passphrase is refused).

![vault verified](screenshots/10_vault_verified.png)
![tamper detected](screenshots/11_tamper_detected.png)

## Part G — Access restrictions and the incident report

1. **Access control log** (bottom of the dashboard) lists each permission check with actor and allowed/denied;
   the chain can be verified (`access.verify_log()`).
2. Press **Open incident report ↗** → a printable HTML page: header with incident reference and status, the
   **disclaimer** ("user-controlled incident chronology … not a legal certification … does not claim automatic
   admissibility"), the chronology table, the sealed evidence records, the integrity verification (chain head,
   Merkle root, inclusion proof verified) and the recent access log.

*CLI:* `[9]` shows responder/auditor denials, five wrong passphrases → lockout, unlock after expiry, and a
valid access log; `[10]` writes `out/incident_report.md` and `.html`; `[11]` shows a 7-day retention shred with a
tombstone and a still-valid ledger.

![incident report](screenshots/12_incident_report.png)

## Edge case / failure scenario to highlight

* **Normal detour prompts (4.7 % of road-work detours).** Start several normal journeys: the prompt is only a
  question and the user closes it with "I'm OK" — nothing reaches anyone.
* **Duress PIN leaves no visible trace** — a bystander sees a normal wrong-PIN error.
* **Offline for minutes** — alerts stay queued and are delivered exactly once after reconnect.
* **Tampering fails at the first check that disagrees**: ciphertext flip is caught by the hash and the AEAD;
  an attacker re-signing with another key is caught by the Ed25519 check; cutting the tail is caught by the
  signed anchor.
* **Mobile layout**: the dashboard collapses to a single column at 390 px without horizontal overflow
  (`screenshots/13_mobile_idle.png`, `14_mobile_distress.png`).
