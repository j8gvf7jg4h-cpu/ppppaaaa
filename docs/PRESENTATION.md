# WitnessSeal — Presentation Outline (12 slides)

**Title slide**
> WitnessSeal — a quiet alarm, a sealed record.
> Discreet personal safety with a tamper-evident evidence seal.
> Park Hae Yong · INVENTRA 2026 · PS-05

---

## Slide 1 — The moment PS-05 is about

*Scenario (synthetic):* It is 22:40. Someone is walking home and notices they are being followed. The phone is in
her hand, but unlocking it, opening an app and calling someone openly is not something she can do right now.
Two days later, she wants to report what happened — and has nothing that can be checked.

**Speaker note:** "The phone is the closest tool, and the hardest one to use in that moment."

## Slide 2 — The problem in three sentences

1. A person in distress often cannot use a phone openly.
2. Evidence is lost when recordings are deleted, timestamps are missing, or the report comes later.
3. A safety app that tracks people or treats every late walk as suspicious breaks the trust it needs.

## Slide 3 — What WitnessSeal does

* **Discreet activation** — triple-tap, duress PIN (looks like a wrong PIN), safe phrase, accessibility shortcut.
* **A question, not an accusation** — contextual assessment on permitted signals suggests "Are you OK?".
* **Minimum disclosure** — only authorised contacts, only the fields their scope allows, coarse location only.
* **Offline resilience** — encrypted queue, pending delivery, exact-once sync on reconnect.
* **Tamper-evident evidence** — AES-256-GCM, SHA-256 chain, Ed25519 signatures, signed Merkle anchors.
* **User-controlled report** — chronology for authorised review, with a plain "not a legal certification" line.

**Speaker note:** six bullets = the six moments of the story: activate → ask → tell → recover → seal → report.

## Slide 4 — Discreet activation and the grace window

* Three quick presses of the side button arm the alert with the screen dark.
* The duress PIN shows *"Incorrect PIN. Try again."* — a bystander sees a mistyped PIN.
* A safe phrase said in an ordinary sentence is matched on the device (simulated keyword spotting; audio never
  leaves the phone).
* An accessibility shortcut is the fallback for users who cannot use the touch screen openly.
* 15-second grace window; the user's cancel code cancels a mistake before anything leaves the phone.

**Show:** screenshots `04_duress_pin_decoy_armed.png`, `05_false_alarm_cancelled.png`.

## Slide 5 — Contextual assessment: context, not one signal

* Ten features from a 60-second check-in window: route deviation, stationary time, acceleration, on-device audio
  event score, check-in overdue, night-time, speed variability, stationary share, sudden stop, reversals.
* Transparent logistic model; the top contributing signals are shown to the user.
* Threshold chosen for a prompt budget (≤ 0.5 % validation false positives), not for headline accuracy.
* Night-time has the smallest coefficient: a normal night walk is not suspicious.
* The output is *possible distress* → a prompt. **Nothing is sent without the user.**

**Show:** chart `02_detection_by_scenario.png` — recall 0.99–1.00 on five simulated distress archetypes, prompt
rate 0–4.7 % on normal hard cases.

## Slide 6 — Results at a glance

| | Contextual model | Single-signal rule |
|---|---|---|
| Precision | 0.990 | 0.817 |
| Recall | 0.998 | 0.848 |
| False-positive rate | 0.010 | 0.190 |

* 5.5 % of normal journeys had any prompt; 100 % of distress journeys had at least one.
* Under 25 % feature noise: precision 0.954, recall 0.992.
* **All synthetic** — the benchmark shows the method, not a field trial.

## Slide 7 — Minimum necessary disclosure

* Contacts are fictional in the demo; each has a consent reference and a scope.
* Payload = alert + incident reference + (scope) coarse location rounded to 250 / 500 / 1000 m + (scope) time.
* Campus desk: alert and time only — **no location**.
* Never shared: exact track, address, evidence content, keys, other people's names, the contact list, any claim
  of an offence.
* Responder payload in the benchmark: coarse point 122.7 m from exact on a 250 m grid, no exact coordinates, no
  evidence.

**Show:** the "What each recipient would receive right now" panel in the dashboard.

## Slide 8 — Offline: queue, pending, exactly once

* Offline alert → 4 messages **QUEUED**; the header says *Alert queued (offline) — pending delivery*.
* Reconnect → **DELIVERED** in order; retries are idempotent by message ID.
* 200 outage scenarios, 618 messages, 20 % simulated packet loss: **200/200 recovered**, 0 duplicates, mean wait
  1.10 s after reconnect.

**Show:** screenshots `08_offline_queued_pending.png`, `09_reconnected_synced.png`.

## Slide 9 — Evidence integrity: keys separated, every change caught

```
passphrase → scrypt → master key → wraps DEK (AES-256-GCM) and Ed25519 signing key separately
record = header + nonce + ciphertext  (header bound as AAD)
record_hash = SHA-256(header | nonce | SHA-256(ciphertext))   prev_hash chain
signature = Ed25519(record_hash);   anchor = signed {seq, head_hash, merkle_root}
```

* 9 attack types × 10 trials: **90/90 detected**; 0 false alarms on 20 pristine verifications; 25/25 Merkle
  inclusion proofs verified.
* Retention 7 / 30 / 90 days: shred content, keep a tombstone with old hashes; ledger stays valid.

**Show:** chart `03_tamper_detection.png`; live: press "Flip a ciphertext bit" then "Restore pristine vault".

## Slide 10 — Access control and the report

* Owner / responder / auditor roles with least privilege; every check goes to a hash-chained access log.
* Five wrong passphrases → 300 s lockout.
* Incident report: chronology, sealed records, verification, inclusion proof — and the disclaimer: a
  user-controlled record, not a legal certification, no claim of automatic admissibility.

**Show:** screenshot `12_incident_report.png`.

## Slide 11 — Limits we own

* Synthetic data: 99 % is separation of modelled distributions, not a phone field trial.
* Audio score and safe phrase are simulated; no audio is captured.
* Road-work detours prompt 4.7 % of the time — why a prompt is only a question.
* No guarantee anyone will come; pending delivery is shown but offline phones cannot send.
* No covert tracking, no offender identification, by design.

## Slide 12 — What is built, and what comes next

* **Built today:** 14-module Python package, 150+ tests, Flask dashboard (single HTML, no CDN), CLI demo,
  benchmark with charts, 14 Playwright screenshots with layout checks, full documentation.
* **Next:** on-device keyword spotting, OS keystore for keys, real push/SMS transport, an external countersignature
  for anchors, and a consented field pilot with participants.
* **Ask:** nothing but the next conversation — thank you.

---

### Demo checklist (90 seconds)

1. Start simulated distress journey → check-in prompt → "I'm OK".
2. Duress PIN → decoy screen → cancel `7315`.
3. Triple-tap → let grace expire → delivered → acknowledge → show payload preview differences.
4. Go offline → safe phrase → pending → reconnect → delivered.
5. Stage audio stub + anchor → verify → flip ciphertext → tamper detected → restore.
6. Open incident report.
