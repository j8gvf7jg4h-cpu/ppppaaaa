# WitnessSeal — Technical Report

**Entrant:** Park Hae Yong (solo) · **Event:** INVENTRA 2026 — National Innovation Hackathon · **Challenge:** PS-05
Intelligent Women Safety, Threat Detection and Emergency Evidence Preservation System · **Built:** 24 December 2026
(within the 24-hour hackathon window).

---

## 1. The challenge, as we read it

PS-05 describes a person who may not be able to use a phone openly, evidence that is lost or altered, and
situations with limited connectivity and uncertain information. Its objective asks for a *privacy-preserving
personal safety solution* that supports discreet emergency assistance, assesses contextual distress signals,
communicates with authorised responders and preserves relevant evidence.

Two words in the expected outcome set the boundaries we designed against: the system must **not** covertly track
individuals, must **not** identify alleged offenders automatically, and must **not** promise a guaranteed
response. We therefore read "threat detection" as **contextual assessment of a possible distress situation** —
a reason to ask the user a quiet question — and never as a judgement about a person or an event.

The problem statement also asks for a demonstration of **cancellation, recovery, access restrictions and
integrity checks**, with fictional or consented actors and synthetic input. Everything in this repository follows
that: all journeys, signals, recipients, audio stubs and incidents are synthetic.

## 2. Target users and scenarios

| User | Situation | What WitnessSeal gives them |
|---|---|---|
| **The person at risk** (primary) | Walking home at night, commuting, on a campus, travelling. Cannot unlock a phone and speak. | A gesture or duress PIN that arms an alert without showing anything; a 15-second grace window and a cancel code so a mistake costs nothing. |
| **An explicitly authorised contact** (flatmate, sister, neighbour) | Receives a short alert and a coarse location. | The minimum needed to check on the person: an incident reference, "please check on them", a rounded position, and nothing else. |
| **A campus on-call desk** | Has a duty to respond but does not need the person's position. | Alert and time only — no location at all, by scope. |
| **The user as her own auditor** | Wants to know whether a record was changed, or who looked at evidence. | One-tap integrity verification and a hash-chained access log. |
| **A reviewer the user chooses** (authorised review) | Reads the chronology later. | A Markdown/HTML incident report with the integrity proof and a clear disclaimer that it is not a legal certification. |

The prototype does not claim to replace police, helplines or emergency services. It shortens the distance between
"something is wrong" and "someone I chose knows, with a record I can verify".

## 3. Constraints and boundaries

* **Privacy first.** No background location history, no contact-list upload, no proximity-to-people signal, no
  face recognition, no offender identification. Evidence never leaves the device in an alert.
* **User control.** Nothing is sent without a user activation. The contextual assessment can only raise a
  check-in prompt ("Are you OK?"). Answering "I'm OK" closes it and sends nothing.
* **Minimum necessary disclosure.** Every recipient has a consent reference and a scope. Locations are rounded
  to a grid (250 / 500 / 1000 m) before they leave the device; the exact point is never copied into a payload.
* **Honest information.** A flag is phrased as *possible distress*; the report never claims an offence occurred.
  An incident report is a user-controlled record, not a legal certification.
* **Limited connectivity.** The phone may be offline for minutes. Alerts queue in encrypted form, show as
  pending, and synchronise on reconnect without duplicates.
* **Accessibility.** Activation has a fallback for users who cannot operate a touch screen openly (a held
  hardware key / voice-access shortcut), and every state is readable as text (colour labels, sensible contrast).
* **Synthetic-only demonstration.** No real person, device, network or emergency service is involved.

## 4. System design

WitnessSeal is a Python package with a pure-Python core and three thin entry points: a scripted CLI demo, a
benchmark runner, and a local Flask dashboard that calls the same engine as the tests.

### 4.1 Contextual assessment

`witnessseal/simulator.py` defines ten features drawn from a 60-second check-in window: route deviation (m),
stationary period (s), peak acceleration (g), on-device audio event score (0–1, simulated), check-in overdue
(s), night-time (0/1), speed variability (CV), stationary fraction, sudden stop (0/1) and direction reversals.
It generates 7 **normal-life hard cases** (commute, bus-stop wait, road-work detour, jog, loud street/music, night
walk, GPS signal loss) and 5 **simulated distress archetypes** (forced stop, off-route following, audio distress
event, missed check-in, isolated night stop).

`witnessseal/assessment.py` standardises the features and fits a logistic regression (transparent coefficients,
fast on a phone). Its output is a probability and the top contributing signals. The threshold is chosen on a
validation split as the lowest threshold whose false-positive rate is ≤ 0.5 % of normal checkpoints — i.e. the
prompt budget is fixed first and recall is maximised inside it. A flagged window produces a `Assessment` with the
prompt text: *"possible distress signals — a quick check-in is suggested. This is a prompt, not a conclusion of
wrongdoing, and nothing has been sent."*

### 4.2 Discreet activation, grace window and cancellation

`witnessseal/activation.py` implements a small state machine: `armed → dispatched | cancelled`.

* **Methods.** `triple_tap` (silent gesture, screen stays dark), `duress_pin` (the lock screen answers
  "Incorrect PIN. Try again." — a decoy — while the alert is armed), `safe_phrase` (on-device keyword spotter,
  simulated: audio never leaves the phone), `accessibility_shortcut` (fallback for users who cannot use the touch
  screen), and `checkin_help` (answering "I need help" to a check-in prompt).
* **Grace window.** 15 s by default. During it the user cancels with their cancel code; nothing has left the
  device. A second gesture does not reset the countdown.
* **Wrong cancel codes** do not disarm the alert and are counted.
* **Cancellation after dispatch** still works: every recipient gets a "false alarm — the user cancelled" notice,
  the incident is marked `CANCELLED_FALSE_ALARM` and the event is sealed in the ledger.
* **Duplicate activation** within an armed incident returns the same incident (idempotent).

### 4.3 Authorised recipients and minimum disclosure

`witnessseal/responders.py` holds a registry of fictional contacts, each with a consent reference, verification
flag, channel and scope (`alert`, `coarse_location`, `time`). The payload builder coarsens the location to that
recipient's grid and assembles only the allowed fields. The incident reference in a payload is a six-hex public
tag (`WS-…`) derived by hashing the internal incident ID, so recipients cannot link incidents.

The disclosure preview in the dashboard shows, for every recipient, the exact JSON they would receive. The
"never shared" list is part of the product, not a footnote: exact track, address, evidence content, keys, other
people's names, the contact list, and any claim that an offence occurred.

### 4.4 Connectivity resilience

`witnessseal/transport.py` is a simulated network with an `online` flag, a per-message latency and an optional
transient packet-loss rate. `witnessseal/outbox.py` is a store-and-forward queue:

```
queue → QUEUED ──(flush while online)──► SENT ──(receipt time reached)──► DELIVERED ──(ack)──► ACKNOWLEDGED
                 └──(offline) stays QUEUED; shown as pending delivery; retried on reconnect
```

Delivery is idempotent by `message_id` (the transport remembers what it already delivered), a lost receipt cannot
double-send, transient failures are retried and marked `FAILED` only after repeated attempts. The queue snapshot
can be encrypted with the vault data key (AES-256-GCM) for storage at rest.

### 4.5 Evidence integrity

`witnessseal/crypto.py` and `witnessseal/vault.py` implement the evidence layer.

**Key separation.**

```
passphrase ──scrypt (N=2^14, r=8, p=1)──► master key
master key ──AES-256-GCM wrap──► data encryption key (DEK)      → confidentiality
master key ──AES-256-GCM wrap──► Ed25519 private signing key     → integrity (cannot decrypt)
```

**Record.**

```
header  = {seq, incident_id, kind, created_at, prev_hash, key_fpr, meta}
aad     = canonical JSON of header
nonce, ciphertext = AES-256-GCM(DEK, content, aad)
record_hash = SHA-256(aad | base64(nonce) | SHA-256(ciphertext))
signature   = Ed25519(signing_key, record_hash)
```

Because the header is bound as associated data, changing a timestamp or a sequence number either breaks the
record hash or the AEAD tag. Because each record carries the previous record's hash, deletion and reordering
break the chain. Because the hash is signed, an attacker who edits *and recomputes* the hash still fails the
signature check.

**Anchors and Merkle proofs.** `anchor()` signs a checkpoint of `{seq, head_hash, merkle_root}`. The Merkle tree
uses domain-separated leaves (`0x00 || record_hash`) and nodes (`0x01 || left || right`), promoting an odd last
leaf. An inclusion proof for one record is a list of sibling hashes; an auditor can verify that a record was in
the anchored set without seeing any content. Anchors catch tail truncation and replacement of a record by an
older valid record.

**Retention.** The user chooses 7, 30 or 90 days per incident. On expiry `shred_incident` rebuilds the chain
without that incident's records and appends a signed `retention_tombstone` that records how many records were
shredded and their old hashes — content is removed, the fact that evidence existed stays verifiable.

**Tamper modes** (used in the demo and the benchmark): ciphertext bit flip, timestamp edit, metadata edit, rogue
re-signing, edit + recompute hash, delete a record, reorder records, truncate the tail, replay an old valid record.

### 4.6 Access control and user protection

`witnessseal/access.py` defines three roles with least privilege: **owner** (read, seal, share, export, retention,
shred), **responder** (view only the shared alert addressed to them, acknowledge), **auditor** (verify integrity,
view manifest, check Merkle proofs — no content). Every check is appended to a hash-chained access log that can
itself be verified. Five wrong passphrases lock unlocking for 300 s. Unlocking re-derives the key with scrypt and
unwraps the DEK — a wrong passphrase fails authenticated decryption rather than a string comparison.

### 4.7 Incident reporting

`witnessseal/report.py` turns the event log, sealed records, verification result, one inclusion proof and the
recent access log into a Markdown or HTML report. The first block after the header is the disclaimer:

> This is a user-controlled incident chronology exported from WitnessSeal for authorised review. … It is not a
> legal certification and does not claim automatic admissibility in any proceeding … It contains no finding that
> an offence occurred and names no other person.

## 5. Key decisions and alternatives considered

| Decision | Alternative | Why we chose it |
|---|---|---|
| Check-in prompt on a flag, never an automatic alert | Auto-send when the model is confident | A false alarm that reaches contacts is costly and can escalate; a question costs nothing and keeps the user in control. |
| Logistic regression on 10 features | Gradient boosting / neural model | Coefficients are explainable to the user and an auditor, training takes ~0.08 s, runs on a phone; the benchmark shows it already separates the modelled scenarios. |
| Coarse grid rounding | Geohash / k-anonymity / snapping to POI | Simple, deterministic, easy to explain ("this 250 m square"), and can never be finer than the recipient's scope allows. |
| Ed25519 + SHA-256 chain + signed Merkle anchor | HMAC only / blockchain | No external ledger is needed; asymmetric verification lets an auditor verify without any secret; Merkle proofs give per-record inclusion. |
| Key separation (DEK vs signing key) | One key for both | A responder or auditor given public material still cannot decrypt; a signing key leak does not expose evidence. |
| Idempotent outbox | Fire-and-forget retries | Offline phones retry; without message IDs a recipient would get duplicates. |
| Tombstone on shred | Delete and re-anchor silently | Retention removes content but keeps the chain honest about what existed. |

## 6. Data provenance

* **No external dataset.** All data are synthetic and produced by `witnessseal/simulator.py` (journeys,
  archetypes, features, labels) with fixed seeds (dataset seed 20261224, journey seed 7, offline seed 11).
* The simulator's distributions are hand-written to overlap on purpose: a normal road-work detour can deviate
  160 m and a normal loud street can reach an audio score of 0.95. Labels are simulation labels, never a claim
  about a real situation.
* The demo's audio "evidence" is a deterministic 600-byte placeholder blob whose header says
  `WITNESSSEAL-SYNTHETIC-AUDIO-PLACEHOLDER v1 | not a real recording`.
* Recipients are fictional contacts invented for the demo; the demo location is a rounded point in central Seoul.

## 7. Validation results

Full method and tables: [EVALUATION.md](EVALUATION.md); raw data: `out/results.json`; charts: `charts/`.

### 7.1 Contextual assessment (held-out test, 1,200 checkpoints)

| Metric | Contextual model | Rule baseline |
|---|---|---|
| Precision | **0.9901** | 0.8170 |
| Recall | **0.9983** | 0.8483 |
| F1 | **0.9942** | 0.8324 |
| Accuracy | **0.9942** | 0.8292 |
| False-positive rate | **0.0100** (6 / 600) | 0.1900 (114 / 600) |
| TP / FP / TN / FN | 599 / 6 / 594 / 1 | 509 / 114 / 486 / 91 |

Threshold 0.1758 (chosen on the validation split for FPR ≤ 0.5 %). Per-archetype recall: forced stop 1.000,
off-route following 0.992, audio distress 1.000, missed check-in 1.000, isolated night stop 1.000. Highest
normal prompt rate: road-work detour 4.7 %, bus-stop wait 1.2 %, loud street 1.2 %, all others 0 %. Under a
stress perturbation (25 % multiplicative feature noise, 5 % binary flips) precision stays 0.954, recall 0.992 and
FPR 4.8 %.

At journey level (6 checkpoints): **5.5 %** of normal journeys raised at least one prompt (mean 0.06 of 6
checkpoints) and **100 %** of distress journeys raised at least one.

### 7.2 Tamper detection

9 attack types × 10 trials on a 12-record, 2-anchor ledger: **90 / 90 detected (100 %)**, 0 problems on 20
pristine verifications, 25 / 25 Merkle inclusion proofs verified, ledger valid after restoring. Problem codes by
attack: ciphertext flip → `payload_hash_mismatch` + `record_hash_mismatch` (and AEAD decryption rejected);
timestamp/metadata edit → `record_hash_mismatch`; rogue re-sign → `signature_invalid`; edit + recompute →
`signature_invalid` + `chain_break` + `anchor_merkle_mismatch`; delete → `seq_mismatch` + `chain_break` +
`ledger_truncated`; reorder → `seq_mismatch` + `chain_break` + `anchor_head_mismatch`; truncate →
`ledger_truncated`; replay → `seq_mismatch` + `chain_break` + `anchor_head_mismatch`.

### 7.3 Offline queue and recovery

200 scenarios, 618 messages, 20 % transient packet loss: **200 / 200 recovered**; 0 messages delivered before
reconnect; 0 duplicate deliveries; 970 transient retries absorbed; mean wait after reconnect 1.10 s (max 1.35 s).

### 7.4 Latency (measured on the benchmark machine; not phone hardware)

| Operation | Mean |
|---|---|
| Passphrase → master key (scrypt, 16 MiB) | 20.5 ms |
| Seal one 4 KiB record (AES-GCM + SHA-256 + Ed25519) | 0.039 ms |
| Open one 4 KiB record | 0.015 ms |
| Verify a 200-record chain + anchors | 15.7 ms total (0.078 ms/record) |
| Merkle root of 200 records | 0.24 ms |
| Merkle proof build + verify | 0.50 ms |
| Ed25519 sign / verify | 19.4 µs / 60.7 µs |
| AES-GCM seal / open 4 KiB | 1.96 µs / 1.79 µs |

### 7.5 Privacy and access control

* An unauthorised recipient id is rejected before any payload exists.
* The responder payload for Contact B (250 m grid) placed the coarse point 122.7 m from the exact position;
  the payload contains no exact latitude/longitude fields and no evidence.
* The campus desk payload carries no location at all.
* 4 denied role/action pairs (responder→read evidence, auditor→read evidence, responder→verify, auditor→export),
  5 allowed pairs; 5 wrong passphrases → locked; 6th attempt raised `LockedOut`; correct passphrase worked after
  the lock expired; the access-log chain verified (19 entries).

### 7.6 Usability of activation and cancellation (design measures)

Measured from the engine, not from a user study: activation requires **3 actions** with triple-tap (one gesture
if the phone supports a hardware shortcut), **5 actions** with the duress PIN; cancelling requires **2 actions**
(enter code, confirm). In the scripted flow the user cancelled with a wrong code at 5 s and with the correct code
within the 15 s window, so no message was queued. A recipient acknowledgement in the simulated flow took one
action. A formal usability test with participants is future work (see Limitations).

## 8. Limitations and known failure cases

* **Synthetic benchmark.** High scores reflect hand-designed, overlapping but still separable distributions.
  Real sensor streams (GPS drift in cities, phone in a bag, crowded places) will be harder; the stress test is
  one crude perturbation, not a field study.
* **Simulated audio.** The audio event score and safe-phrase detection are simulated inputs; no audio model,
  wake-word or recording is included, and no audio is ever captured in the demo.
* **Boundary cases.** An unfamiliar but innocent route change (road works) was the most common normal prompt
  (4.7 %). A user who ignores check-ins is not detected at all unless they opted into an armed check-in — by design.
* **Connectivity.** A phone offline for hours cannot deliver anything until it reconnects; the outbox shows
  pending but offers no guarantee. Battery death is not modelled.
* **Trusted contacts and false alarms.** Recipients may act on a prompt the user dismisses; the cancel notice
  mitigates this only if they receive it.
* **Not legal evidence.** The report is a user-controlled record with verifiable integrity; whether and how a
  court accepts it is outside the prototype's control.
* **Retention tombstone** reveals that an incident existed and when it was shredded (by design).

## 9. Realistic deployment considerations

* **Device integration.** On a phone, triple-tap maps to a hardware button shortcut, the duress PIN to the lock
  screen keypad, the accessibility shortcut to the OS accessibility service, and the safe phrase to an on-device
  keyword spotter. Evidence keys belong in the OS keystore/secure enclave with biometric-gated unlock.
* **Transport.** The simulated transport would be replaced by push/SMS providers for the alert and a small
  end-to-end encrypted relay for evidence manifests. The idempotent message IDs and state machine carry over.
* **Coarse location.** Grid rounding could be replaced by a privacy budget or k-anonymity check when population
  density is available, while keeping the "never finer than scope" rule.
* **Anchors.** Checkpoints could be countersigned by an external timestamping service or a campus security
  desk's key, giving an independent witness without a blockchain.
* **Consent and law.** Recipients must consent; data-protection law (e.g. KR PIPA, GDPR) requires a lawful basis,
  retention limits (the 7/30/90-day choice fits this) and a deletion path (the tombstone implements it).
* **Battery and false alarms.** Assessment runs only at scheduled check-ins, not continuously; the threshold can
  be tuned per user to trade prompts for recall.

## 10. Reproducibility

```bash
python3 -m pip install -r requirements.txt
python3 -m pytest tests -q
python3 -m witnessseal.cli study     # regenerates out/results.json, out/report.md, charts/*.png
python3 -m witnessseal.cli demo      # regenerates out/demo_transcript.md, out/incident_report.*, out/demo_vault/
python3 -m witnessseal.cli serve     # dashboard at http://127.0.0.1:8050
python3 scripts/screenshot_demo.py   # optional: Playwright walkthrough -> docs/screenshots/
```

Environment used: Python 3.12, Linux x86-64. Dependencies are listed in `requirements.txt`.
