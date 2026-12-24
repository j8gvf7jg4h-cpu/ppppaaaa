# WitnessSeal incident record — WS-3E8420

Generated: 2026-12-24 11:02:39 KST

**Status:** Alert dispatched

> This is a user-controlled incident chronology exported from WitnessSeal for authorised review. It records what the app observed, what the user did, and what was shared with whom. It is not a legal certification and does not claim automatic admissibility in any proceeding; whether it is accepted as evidence is for a court or authority to decide. It contains no finding that an offence occurred and names no other person.

## Incident

| Field | Value |
|---|---|
| Reference | WS-3E8420 |
| Opened | 2026-12-24 11:00:22 KST |
| Activation method | Safe phrase (simulated on-device keyword spotting) |
| Grace window | 15.0 s |
| Contextual assessment | probability 0.9994 · possible_distress |

## Chronology

| # | Time | Event | Detail |
|---|---|---|---|
| 1 | 2026-12-24 11:00:22 KST | journey_checkpoint | synthetic distress checkpoint · Simulated audio distress event · p=0.999 · flagged=true |
| 2 | 2026-12-24 11:00:22 KST | activation | method=safe_phrase (Safe phrase (simulated on-device keyword spotting)) · silent=true · grace=15s |
| 3 | 2026-12-24 11:00:38 KST | alert_dispatched | grace window ended after 15 s · 4 recipient payload(s) queued |
| 4 | 2026-12-24 11:02:38 KST | network_online | simulated connectivity change |
| 5 | 2026-12-24 11:02:39 KST | delivery_receipts | 4 alert(s) delivered |
| 6 | 2026-12-24 11:02:39 KST | evidence_sealed | kind=audio_stub · seq=25 |
| 7 | 2026-12-24 11:02:39 KST | evidence_sealed | kind=witness_note · seq=26 |
| 8 | 2026-12-24 11:02:39 KST | ledger_anchored | anc_0001 · seq=26 · merkle=e46501b2bd6fbdf8… |
| 9 | 2026-12-24 11:02:39 KST | tamper_simulated | Flipped one bit in the ciphertext of record 13 |
| 10 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 11 | 2026-12-24 11:02:39 KST | tamper_simulated | Moved record 13 timestamp forward by one hour |
| 12 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 13 | 2026-12-24 11:02:39 KST | tamper_simulated | Changed public metadata of record 13 |
| 14 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 15 | 2026-12-24 11:02:39 KST | tamper_simulated | Re-signed record 13 with a different (rogue) key |
| 16 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 17 | 2026-12-24 11:02:39 KST | tamper_simulated | Edited record 13 timestamp and recomputed its hash without the signing key |
| 18 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 19 | 2026-12-24 11:02:39 KST | tamper_simulated | Deleted record 13 from the middle of the ledger |
| 20 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 21 | 2026-12-24 11:02:39 KST | tamper_simulated | Swapped the last two records |
| 22 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 23 | 2026-12-24 11:02:39 KST | tamper_simulated | Removed the last 2 record(s) from the ledger tail |
| 24 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |
| 25 | 2026-12-24 11:02:39 KST | tamper_simulated | Replaced the last record with an old valid record (replay) |
| 26 | 2026-12-24 11:02:39 KST | vault_restored | pristine ledger restored after the tamper demonstration |

## Sealed evidence records

| Seq | Kind | Time | Record hash |
|---|---|---|---|
| 19 | journey_checkpoint | 2026-12-24 11:00:22 KST | `f626eb8e1d441f23…` |
| 20 | assessment | 2026-12-24 11:00:22 KST | `c724550da818730f…` |
| 21 | checkin_prompt | 2026-12-24 11:00:22 KST | `7f351fef414aa9d3…` |
| 22 | activation | 2026-12-24 11:00:22 KST | `c242b89ca93b8185…` |
| 23 | alert_dispatch | 2026-12-24 11:00:38 KST | `009f72a51ed96b16…` |
| 24 | delivery_receipts | 2026-12-24 11:02:39 KST | `69b4d01f9c69555d…` |
| 25 | audio_stub | 2026-12-24 11:02:39 KST | `c4ea74ab2d92dafa…` |
| 26 | witness_note | 2026-12-24 11:02:39 KST | `1478d1fc286fc63e…` |

## Integrity verification

- Chain valid: **yes** (26 records, 1 signed checkpoints)
- Chain head: `1478d1fc286fc63ede7b7b1a0c1a6a86699b0bf3ae6a43fd5b9c95c1bc8ad66a`
- Merkle root: `e46501b2bd6fbdf8e5c0982888709e6cbb579fd0d5fdee9a7dd7436d09e3756b`
- Inclusion proof for record 19 verified against root: **yes**

## Access log (recent)

| # | Time | Actor | Action | Allowed |
|---|---|---|---|---|
| 1 | 2026-12-24 11:00:00 KST | owner | share_alert | yes |
| 2 | 2026-12-24 11:00:05 KST | owner | share_alert | yes |
| 3 | 2026-12-24 11:00:22 KST | responder | view_shared_summary | yes |
| 4 | 2026-12-24 11:00:22 KST | owner | share_alert | yes |
| 5 | 2026-12-24 11:02:39 KST | owner | seal_evidence | yes |
| 6 | 2026-12-24 11:02:39 KST | owner | seal_evidence | yes |
| 7 | 2026-12-24 11:02:39 KST | owner | verify_integrity | yes |
| 8 | 2026-12-24 11:02:39 KST | responder | view_shared_summary | yes |
| 9 | 2026-12-24 11:02:39 KST | responder | read_evidence | no |
| 10 | 2026-12-24 11:02:39 KST | auditor | read_evidence | no |
| 11 | 2026-12-24 11:02:39 KST | responder | verify_integrity | no |
| 12 | 2026-12-24 11:02:39 KST | auditor | view_manifest | yes |
| 13 | 2026-12-24 11:02:39 KST | owner | export_report | yes |
