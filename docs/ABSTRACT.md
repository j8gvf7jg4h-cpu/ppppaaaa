# WitnessSeal — Abstract

**INVENTRA 2026 · PS-05 · Park Hae Yong**

A person in distress often cannot use a phone openly: unlocking it, opening an app and speaking takes seconds
and tells everyone nearby what is happening. Evidence is just as fragile — recordings are deleted, timestamps
are missing, and an incident reported later has nothing that can be checked. WitnessSeal is a local-first
prototype that covers the whole path from a quiet signal to a reviewable record, without tracking anyone.

**Discreet activation.** Three quick presses of the side button arm an alert with the screen dark; a duress PIN
shows the ordinary "Incorrect PIN. Try again." screen while the alert is armed silently; a safe phrase is matched
on the device (simulated keyword spotting); an accessibility shortcut is the fallback for users who cannot use
the touch screen. A 15-second grace window and a user cancel code handle false alarms — cancelling before the
window leaves nothing on the device, and cancelling later sends a "false alarm" notice.

**Contextual assessment, not accusation.** Ten permitted signals from a 60-second check-in window (route
deviation, stationary time, acceleration, an on-device audio event score, check-in lateness, night-time, speed
variability, stationary share, sudden stop, reversals) feed a transparent logistic model. A flag only raises a
discreet "Are you OK?" prompt; it never concludes wrongdoing and never sends anything by itself. On 1,200 held-out
synthetic checkpoints the model reaches precision 0.990, recall 0.998 and a 1.0 % false-prompt rate, against
0.817 / 0.848 / 19.0 % for single-signal rules; under 25 % feature noise precision stays 0.954.

**Minimum disclosure.** Each contact the user authorised has a consent reference and a scope. Payloads contain
the alert and, at most, a location rounded to that contact's grid (250 / 500 / 1000 m); evidence, exact tracks,
addresses and anyone's identity are never shared.

**Integrity and resilience.** Evidence is sealed in an AES-256-GCM encrypted, SHA-256 hash-chained ledger; each
record carries an Ed25519 signature and the chain head is anchored with a signed Merkle root, with inclusion
proofs for single records. Keys are separated (passphrase → scrypt → master key → data key and signing key).
Nine attack types — bit flip, timestamp edit, rogue re-sign, edit-and-rehash, delete, reorder, truncate, replay,
metadata edit — were all detected (90/90 trials). While offline, alerts wait in an encrypted queue shown as
pending and synchronise exactly once on reconnect: 200/200 outage scenarios recovered with no duplicates.

**User control and reporting.** Owner, responder and auditor roles with least privilege, unlock lockout and a
hash-chained access log; retention choices of 7, 30 or 90 days shred content while a tombstone keeps the old
hashes verifiable. The incident chronology exports as Markdown/HTML with the integrity proof and a plain
disclaimer: it is a user-controlled record, not a legal certification. All data are synthetic; no real person,
device, network or emergency service is involved.
