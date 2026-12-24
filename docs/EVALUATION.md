# WitnessSeal — Evaluation

Everything in this document is produced by running the code in this repository on synthetic data:
`python3 -m witnessseal.cli study` writes `out/results.json`, `out/report.md` and the figures in `charts/`.
Numbers below are from the run recorded in `out/results.json` (24 Dec 2026, seed 20261224).

## 1. Measurement definitions

| Term | Definition |
|---|---|
| Checkpoint | One 60-second assessment window drawn from the simulator (10 features) |
| Flag / prompt | Model probability ≥ deployed threshold → the UI suggests a discreet check-in ("Are you OK?") |
| True positive | A simulated distress checkpoint that is flagged |
| False positive | A normal checkpoint that is flagged (an unnecessary prompt — never an alert) |
| False-positive rate (FPR) | false positives / normal checkpoints |
| Recall | true positives / distress checkpoints |
| Threshold | Lowest validation threshold with validation FPR ≤ 0.5 %; then frozen and applied to the test split |
| Journey | Six checkpoints; a journey is flagged if at least one checkpoint is flagged (prompt only) |
| Tamper detection | A tamper mode applied to a valid 12-record ledger makes `verify()` return `ok = False` |
| Offline recovery | Messages queued while offline are all delivered exactly once after reconnect |
| Latency | Wall-clock `time.perf_counter()` on the benchmark machine |

## 2. Data generating process

`witnessseal/simulator.py` generates all data from documented distributions (no real data anywhere).

* **Normal archetypes (7):** commute, bus-stop/light wait, road-work detour, jog/run, loud street or music,
  night walk home, GPS signal loss — chosen to collide with some distress cues on a single feature.
* **Distress archetypes (5):** forced stop, off-route following, audio distress event, missed check-in, isolated
  night stop.
* Splits: train 2,400 (55 % normal), validation 1,200 (55 % normal), test 1,200 (50 % normal / 50 % distress).
  Journey benchmark: 200 normal + 200 distress journeys × 6 checkpoints (seed 7).

The labels are simulation labels. They are not a claim about any real person or situation.

## 3. Contextual assessment

Model: `StandardScaler + LogisticRegression(alpha=1.0, lbfgs)` on 10 features.

Deployed threshold: **0.1758**.

### 3.1 Held-out test results

| Metric | Contextual model | Rule baseline* |
|---|---|---|
| Precision | 0.9901 | 0.8170 |
| Recall | 0.9983 | 0.8483 |
| F1 | 0.9942 | 0.8324 |
| Accuracy | 0.9942 | 0.8292 |
| ROC AUC | 1.0000 | 0.8292 |
| False-positive rate | 0.0100 | 0.1900 |
| False-negative rate | 0.0017 | 0.1517 |
| TP / FP / TN / FN | 599 / 6 / 594 / 1 | 509 / 114 / 486 / 91 |

\* The baseline flags when `audio_event_score ≥ 0.6` **or** `route_deviation_m ≥ 120` **or**
`checkin_overdue_s ≥ 120` — three single-signal rules. The comparison shows the value of combining context: the
rule prompts on 19 % of normal checkpoints while missing 15 % of distress checkpoints.

Validation split (used for the threshold): precision 0.9945, recall 1.0000, FPR 0.0046 (3 / 660).

### 3.2 Recall by simulated distress archetype (test)

| Archetype | n | Recall | Mean probability |
|---|---|---|---|
| Simulated forced stop | 120 | 1.0000 | 1.000 |
| Simulated off-route following | 120 | 0.9917 | 0.983 |
| Simulated audio distress event | 120 | 1.0000 | 0.986 |
| Simulated missed check-in | 120 | 1.0000 | 0.995 |
| Simulated isolated night stop | 120 | 1.0000 | 0.996 |

### 3.3 Check-in prompt rate on normal-life hard cases (test)

| Normal archetype | n | Prompt rate |
|---|---|---|
| Normal commute | 86 | 0.0000 |
| Normal wait (bus stop / lights) | 86 | 0.0116 |
| Normal detour (road works) | 86 | 0.0465 |
| Normal jog / run | 86 | 0.0000 |
| Normal loud street / music | 86 | 0.0116 |
| Normal night walk home | 85 | 0.0000 |
| Normal GPS signal loss | 85 | 0.0000 |

The road-work detour is the most common normal prompt: a sustained off-route deviation looks like one of the
distress archetypes on its own; the model still prompts on only 4.7 % of them because the other signals stay
normal. This is the expected failure mode of a context model and the reason a prompt is not an alert.

### 3.4 Stress perturbation

Test features multiplied by log-normal(1, 0.25) noise; `is_night` and `sudden_stop` flipped with 5 % probability;
same threshold:

| Metric | Value |
|---|---|
| Precision | 0.9535 |
| Recall | 0.9917 |
| F1 | 0.9722 |
| False-positive rate | 0.0483 |

### 3.5 Journey level

| Measure | Value |
|---|---|
| Normal journeys with ≥ 1 prompt | 5.50 % (mean 0.06 prompted checkpoints of 6) |
| Distress journeys with ≥ 1 prompt | 100.00 % (mean 4.01 prompted checkpoints of 6) |

### 3.6 Coefficients (standardised features)

| Feature | Coefficient |
|---|---|
| Route deviation (m) | 3.1157 |
| Stationary period (s) | 2.9677 |
| Check-in overdue (s) | 2.8923 |
| Speed variability (CV) | 2.0014 |
| Peak acceleration (g) | 1.9062 |
| Share of window stationary | 1.7005 |
| On-device audio event score | 1.6415 |
| Sudden stop | 0.5896 |
| Direction reversals | 0.4275 |
| Night-time | 0.2244 |

Night-time carries the least weight — deliberately, so that a normal night walk is not treated as suspicious.

Figures: `charts/01_threshold_tradeoff.png`, `02_detection_by_scenario.png`, `05_model_vs_baseline.png`,
`06_model_coefficients.png`.

## 4. Tamper detection

Ledger: 12 records, 2 signed anchors (after record 6 and record 12). Each mode is applied 10 times to different
records; the ledger is restored between trials.

| Attack | Detected | Rate | Main problem codes |
|---|---|---|---|
| Flip a ciphertext bit | 10/10 | 100 % | `payload_hash_mismatch`, `record_hash_mismatch` |
| Edit a timestamp | 10/10 | 100 % | `record_hash_mismatch` |
| Edit public metadata | 10/10 | 100 % | `record_hash_mismatch` |
| Forge / re-sign with a rogue key | 10/10 | 100 % | `signature_invalid` |
| Edit and recompute the hash | 10/10 | 100 % | `anchor_merkle_mismatch`, `signature_invalid`, `chain_break` |
| Delete a record | 10/10 | 100 % | `seq_mismatch`, `ledger_truncated`, `chain_break` |
| Reorder records | 10/10 | 100 % | `seq_mismatch`, `chain_break`, `anchor_head_mismatch` |
| Truncate the ledger tail | 10/10 | 100 % | `ledger_truncated` |
| Replay an old valid record | 10/10 | 100 % | `seq_mismatch`, `chain_break`, `anchor_head_mismatch` |

Overall **90/90 (100 %)**. Pristine ledger verified 20 times with **0 false alarms**; 25/25 random Merkle
inclusion proofs verified; ledger valid after restore (`restored_ok: true`). For the ciphertext bit-flip, AEAD
decryption of the altered record also fails (`CryptoError`), verified in `tests/test_vault.py`.

Figure: `charts/03_tamper_detection.png`.

*Known failure case:* truncating the ledger **exactly at an anchor boundary** (removing records after the last
anchor without removing the anchor) is not detectable by the anchor alone — the removed records were never
anchored. Anchoring after every logical group (the demo anchors after evidence staging) narrows the window; an
external countersignature of anchors would close it.

## 5. Offline queue and recovery

Setup: 200 scenarios with 1–5 messages each, 1–4 recipient channels, a simulated outage of 30–600 s, and a
20 % transient packet-loss rate on send attempts.

| Measure | Value |
|---|---|
| Scenarios / messages | 200 / 618 |
| Recovery success | **200 / 200 (100 %)** |
| Duplicate deliveries | 0 |
| Messages delivered before reconnect | 0 |
| Queued while offline | 618 |
| Transient retries absorbed | 970 |
| Mean delivery wait after reconnect | 1.099 s |
| Max delivery wait after reconnect | 1.348 s |

A duplicate send of an already delivered message does not create a second delivery (idempotent by
`message_id`), checked per scenario.

## 6. Latency

Measured on the benchmark machine (Python 3.12, Linux x86-64 container), not on phone hardware:

| Operation | n | Mean | p95 |
|---|---|---|---|
| Passphrase → master key (scrypt, 16 MiB) | 5 | 20.47 ms | — |
| Seal one 4 KiB record (AES-GCM + SHA-256 + Ed25519) | 200 | 0.039 ms | — |
| Open one 4 KiB record | 100 | 0.015 ms | — |
| Verify 200-record chain + anchors | 1 | 15.67 ms total (0.0784 ms/record) | — |
| Merkle root of 200 records | 20 | 0.242 ms | — |
| Merkle proof build + verify | 20 | 0.498 ms | — |
| Ed25519 sign | 200 | 19.39 µs | — |
| Ed25519 verify | 200 | 60.68 µs | — |
| AES-GCM seal 4 KiB | 200 | 1.96 µs | — |
| AES-GCM open 4 KiB | 200 | 1.79 µs | — |

Figure: `charts/04_latency.png`. Absolute numbers will differ on a phone; the point is that sealing a record is
sub-millisecond and verification is linear and fast enough to run on demand.

## 7. Privacy and access control

| Check | Result |
|---|---|
| Unauthorised recipient rejected | true |
| Responder payload minimal (no exact position) | true — coarse point 122.7 m from exact on a 250 m grid |
| Campus desk payload carries no location | true |
| Role checks denied (responder→read evidence, auditor→read evidence, responder→verify, auditor→export) | 4 |
| Role checks allowed (owner→read, owner→verify, responder→view summary, auditor→verify, auditor→manifest) | 5 |
| Wrong passphrases → locked after 5 | true |
| 6th attempt raises `LockedOut` | true |
| Unlock succeeds after lock expiry | true |
| Auditor manifest contains no content | true |
| Access-log hash chain valid | true (19 entries) |

## 8. Usability of activation and cancellation

These are design measures from the engine and the scripted flow (no participant study was run):

| Action | Steps | Notes |
|---|---|---|
| Arm via triple-tap | 3 quick presses (1 hardware shortcut) | screen stays dark; no on-screen confirmation |
| Arm via duress PIN | type 4 digits + confirm | lock screen shows "Incorrect PIN. Try again." |
| Arm via safe phrase | 1 phrase | simulated on-device keyword spotting |
| Arm via accessibility shortcut | 1 held key / voice shortcut | fallback for users who cannot use the touch screen openly |
| Cancel a false alarm | 2 (code + confirm) | wrong code does not disarm; wrong attempt is counted |
| Answer a check-in | 1 tap | "I'm OK" closes the prompt and sends nothing |

## 9. Reproduce

```bash
python3 -m witnessseal.cli study      # writes out/results.json, out/report.md, charts/*.png
python3 -m pytest tests -q            # 150+ tests
python3 -m witnessseal.cli demo       # text walkthrough -> out/demo_transcript.md
```

## 10. Known failure cases and limits

* The synthetic distributions are separable; the benchmark says the method works on them, not on real phones.
* The stress test is one perturbation, not a full robustness study.
* Normal road-work detours prompt in 4.7 % of checkpoints.
* A user who ignores check-ins is not alerted on by the system unless they opted into an armed check-in.
* Ledger truncation exactly at an anchor boundary is not detectable from anchors alone (see §4).
* Audio event score and safe-phrase matching are simulated, not a trained model.
