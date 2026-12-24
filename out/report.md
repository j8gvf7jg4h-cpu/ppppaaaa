# WitnessSeal benchmark report

Generated: 2026-12-24T11:52:30+09:00 · model `witnessseal-ctx-lr-v1` · seed 20261224

All data in this report are synthetic, produced by `witnessseal/simulator.py`.

## 1. Contextual distress assessment (held-out test split)

Threshold **0.1758** (lowest threshold on the validation split with false-positive rate <= 0.5%).

| Metric | Contextual model | Rule baseline |
|---|---|---|
| Precision | 0.9901 | 0.8170 |
| Recall | 0.9983 | 0.8483 |
| F1 | 0.9942 | 0.8324 |
| Accuracy | 0.9942 | 0.8292 |
| False-positive rate | 0.0100 | 0.1900 |
| ROC AUC | 1.0000 | 0.8292 |
| TP / FP / TN / FN | 599 / 6 / 594 / 1 | 509 / 114 / 486 / 91 |

Stress perturbation (25 % multiplicative noise, 5 % binary flips, same threshold): precision 0.9535, recall 0.9917, FPR 0.0483.

### Recall by simulated distress archetype

| Archetype | n | Recall |
|---|---|---|
| Simulated forced stop | 120 | 1.0000 |
| Simulated off-route following | 120 | 0.9917 |
| Simulated audio distress event | 120 | 1.0000 |
| Simulated missed check-in | 120 | 1.0000 |
| Simulated isolated night stop | 120 | 1.0000 |

### Prompt rate on normal-life hard cases

| Normal archetype | n | Prompt rate |
|---|---|---|
| Normal commute | 86 | 0.0000 |
| Normal wait (bus stop / lights) | 86 | 0.0116 |
| Normal detour (road works) | 86 | 0.0465 |
| Normal jog / run | 86 | 0.0000 |
| Normal loud street / music | 86 | 0.0116 |
| Normal night walk home | 85 | 0.0000 |
| Normal GPS signal loss | 85 | 0.0000 |

## 2. Journey-level results (6 checkpoints per journey)

- Normal journeys with at least one check-in prompt: **5.50%** (mean prompted checkpoints 0.06 of 6)
- Distress journeys with at least one prompt: **100.00%**

## 3. Tamper detection (9 attack types × 10 trials)

| Attack | Detected | Rate | Main problem codes |
|---|---|---|---|
| Flip a ciphertext bit | 10/10 | 100% | payload_hash_mismatch, record_hash_mismatch |
| Edit a timestamp | 10/10 | 100% | record_hash_mismatch |
| Edit public metadata | 10/10 | 100% | record_hash_mismatch |
| Forge / re-sign with a rogue key | 10/10 | 100% | signature_invalid |
| Edit and recompute the hash | 10/10 | 100% | anchor_merkle_mismatch, signature_invalid, chain_break |
| Delete a record | 10/10 | 100% | seq_mismatch, ledger_truncated, chain_break |
| Reorder records | 10/10 | 100% | seq_mismatch, chain_break, anchor_head_mismatch |
| Truncate the ledger tail | 10/10 | 100% | ledger_truncated |
| Replay an old valid record | 10/10 | 100% | seq_mismatch, chain_break, anchor_head_mismatch |

Overall **90/90 (100.0%)**; pristine verifications: 20 with 0 false alarms; Merkle inclusion checks 25/25 verified; restored ledger valid: True.

## 4. Offline queue & recovery

- Scenarios: 200 (618 messages), link loss 20% transient packet loss on send attempts
- Recovery success: **200/200 (100.0%)**; duplicate deliveries 0; delivered before reconnect 0
- Mean wait after reconnect: 1.099 s (max 1.348 s); transient retries 970

## 5. Latency (measured, not estimated)

| Operation | n | Mean | p95 |
|---|---|---|---|
| Passphrase → master key (scrypt, 16 MiB) | 5 | 20.47 ms | 20.84 ms |
| Seal one 4 KiB record (AES-GCM + SHA-256 + Ed25519) | 200 | 0.039 ms | 0.039 ms |
| Open one 4 KiB record | 100 | 0.015 ms | 0.01 ms |
| Verify a 200-record chain + anchors | 1 | 15.67 ms total (0.0784 ms/record) | — |
| Merkle root of 200 records | 20 | 0.242 ms | — |
| Merkle proof build + verify | 20 | 0.498 ms | — |
| Ed25519 sign | 200 | 19.39 µs | — |
| Ed25519 verify | 200 | 60.68 µs | — |
| AES-GCM seal 4 KiB | 200 | 1.96 µs | — |
| AES-GCM open 4 KiB | 200 | 1.79 µs | — |

Platform: Python 3.12.16 · Linux-6.12.123-guest-1.2-x86_64-with-glibc2.41. Measured on the benchmark machine, not on a phone; absolute numbers will differ on mobile hardware.

## 6. Privacy and access control

- Unauthorised recipient rejected: True; responder payload minimal (no exact position): True (coarse point 122.7 m from exact, grid 250 m)
- Campus desk payload carries no location: True
- Role checks denied: 4, allowed: 5
- Lockout: 5 wrong attempts → locked: True, 6th attempt raised LockedOut: True, unlocked after expiry: True
- Auditor manifest contains no content: True; access-log chain valid: True (19 entries)
