# WitnessSeal — a quiet alarm, a sealed record

**Discreet personal safety with a tamper-evident evidence seal.**

**Entrant:** Park Hae Yong (solo) · **Event:** INVENTRA 2026 — National Innovation Hackathon (AltairX Tech · Unstop)
**Problem statement:** PS-05 — Intelligent Women Safety, Threat Detection and Emergency Evidence Preservation System
**Built during the official 24-hour hackathon window** (23 Dec 2026 18:00 IST – 24 Dec 2026 18:00 IST).

> A person in distress may be unable to unlock a phone and call for help openly, and an incident reported later
> often has no record that anyone can verify. WitnessSeal arms an alert with a gesture nobody around has to
> recognise, turns on-device context into a question rather than an accusation ("Are you OK?"), sends only the
> minimum necessary information to contacts the user explicitly authorised, and seals every piece of evidence in
> an encrypted, signed, hash-chained ledger that shows at once if anyone changed it.

![WitnessSeal dashboard — simulated distress checkpoint with a discreet check-in prompt](docs/screenshots/03_distress_checkin_prompt.png)

---

## The problem

Women may face harassment, stalking or threats in public spaces, workplaces, campuses and during travel. When it
happens, the phone is often the one object that cannot be used openly: a call takes seconds to place and tells
everyone around what is happening. Evidence is just as fragile — recordings are deleted, timestamps are not
recorded, and an incident is reported later with nothing that can be checked. At the same time, an alert system
that tracks people or treats every late walk home as a suspect destroys the trust it depends on.

## The solution

WitnessSeal is a local-first safety prototype with seven parts that cover the whole path from a quiet signal to
a reviewable record:

| Part | What it does | Where |
|---|---|---|
| **Permitted signals** | A check-in window combines route deviation, stationary time, acceleration, an on-device audio event score, check-in lateness and night-time. Proximity to other people is deliberately *not* a signal. | `witnessseal/simulator.py` |
| **Contextual assessment** | A small, transparent on-device logistic model outputs *possible distress* and the signals that drove it. It only suggests a discreet check-in — never a conclusion of wrongdoing, never an automatic alert. | `witnessseal/assessment.py` |
| **Discreet activation** | Triple-tap, duress PIN at the lock screen (looks like a mistyped PIN), an on-device safe phrase (simulated keyword spotter), and an accessibility shortcut fallback. A 15-second grace window and a cancel code handle false alarms. | `witnessseal/activation.py` |
| **Minimum-necessary disclosure** | Each recipient is a fictional contact the user authorised with a consent reference and its own scope. Payloads carry the alert and, at most, a location rounded to that recipient's grid (250 / 500 / 1000 m). Evidence, exact tracks, addresses and anyone's identity are never shared. | `witnessseal/responders.py` |
| **Connectivity resilience** | A store-and-forward outbox keeps alerts in an encrypted queue while offline, shows *pending delivery*, syncs in order on reconnect and is idempotent by message ID. Delivery states: `QUEUED → SENT → DELIVERED → ACKNOWLEDGED`. | `witnessseal/outbox.py`, `transport.py` |
| **Evidence integrity** | AES-256-GCM evidence with a scrypt-derived passphrase key, a separate data key and a separate Ed25519 signing key; SHA-256 hash chain; signed Merkle-root anchors; inclusion proofs; retention choices (7 / 30 / 90 days) with a hash-keeping tombstone when records are shredded. | `witnessseal/vault.py`, `crypto.py` |
| **User protection & reporting** | Owner / responder / auditor roles, unlock lockout, a hash-chained access log, and a user-controlled incident chronology exported as Markdown and HTML — with a plain statement that it is not a legal certification. | `witnessseal/access.py`, `report.py` |

Two interfaces drive the same engine: a single-page local web dashboard (`python -m witnessseal.cli serve`) and a
scripted CLI demo (`python -m witnessseal.cli demo`).

## Architecture

![WitnessSeal architecture](charts/07_architecture.png)

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, data flow, key management, threat model and
the boundary of what each role can see. The key separation is:

```
passphrase ──scrypt──► master key ──wraps──► AES-256-GCM data key (confidentiality)
                                   └─wraps──► Ed25519 signing key (integrity, cannot decrypt)
```

A record is `header + nonce + ciphertext`, bound together as AES-GCM associated data, then hashed with the
previous record's hash and signed. An anchor signs the chain head *and* a Merkle root, so edits, deletions,
reordering, replay of an old valid record, tail truncation and even "edit and recompute the hash" are all
detected.

## Quick start

```bash
python3 -m pip install -r requirements.txt

python3 -m pytest tests -q                    # full test suite
python3 -m witnessseal.cli demo               # scripted synthetic demo -> out/demo_transcript.md
python3 -m witnessseal.cli study              # benchmark -> out/results.json, out/report.md, charts/
python3 -m witnessseal.cli serve --port 8050  # dashboard on http://127.0.0.1:8050
python3 -m witnessseal.cli verify out/demo_vault   # verify a vault directory on disk
```

The demo dashboard is a single HTML page with inline CSS/JS and no CDN. A Playwright script
(`scripts/screenshot_demo.py`) clicks through the real UI, checks for layout overflow and saves the screenshots
in `docs/screenshots/`.

### Run the demo (dashboard)

1. **Start simulated distress journey** → the assessment card shows a probability and the main contributing
   signals, and offers a discreet check-in. Nothing has been sent.
2. **Duress PIN at lock screen** → the phone mock shows "Incorrect PIN. Try again." while the alert is armed
   silently. Enter cancel code `7315` (demo) to cancel the false alarm.
3. **Triple-tap → "Let the grace window run out"** → four authorised recipients receive scope-filtered payloads;
   the outbox shows `DELIVERED`, and a recipient acknowledgement moves the incident to `ACKNOWLEDGED`.
4. **Go offline → arm with the safe phrase → grace expires** → the outbox shows 4 pending; **Reconnect** drains
   the queue.
5. **Evidence vault** → stage a witness note and a synthetic audio stub, sign a checkpoint, **Verify integrity**;
   then press one of the nine tamper buttons and see exactly which record and which check failed. **Restore
   pristine vault** puts it back.
6. **Open incident report ↗** → the user-controlled chronology with the integrity proof and disclaimer.

The CLI demo walks through the same flow in text, including a wrong cancel code, a disk round-trip, access
denials and a 7-day retention shred.

## Results (synthetic benchmark, see [docs/EVALUATION.md](docs/EVALUATION.md))

All data come from the documented simulator (`witnessseal/simulator.py`) — no real people, recordings or
locations. Numbers below are from `out/results.json` (seed 20261224, 2026-12-24).

| Evaluation | Result |
|---|---|
| Contextual assessment, held-out test (1,200 checkpoints) | precision **0.990**, recall **0.998**, F1 **0.994**, false-positive rate **0.010** (6 of 600 normal checkpoints prompted) |
| Single-signal rule baseline | precision 0.817, recall 0.848, FPR 0.190 |
| Stress perturbation (25 % multiplicative noise, 5 % flips) | precision 0.954, recall 0.992, FPR 0.048 |
| Journey level (6 checkpoints each) | normal journeys with any prompt **5.5 %**; distress journeys with any prompt **100 %** |
| Tamper detection (9 attack types × 10 trials) | **90 / 90 (100 %)**, 0 false alarms on 20 pristine verifications, 25/25 Merkle proofs verified |
| Offline queue & recovery (200 scenarios, 618 messages, 20 % packet loss) | **200 / 200 recovered**, 0 duplicates, mean wait after reconnect 1.10 s |
| Latency (measured on this machine, not a phone) | seal one 4 KiB record **0.039 ms**, open 0.015 ms, verify 200-record chain 15.7 ms (0.078 ms/record), scrypt unlock 20.5 ms |
| Access control | unauthorised recipient rejected; responder gets a coarse point 122.7 m from the exact position (250 m grid); campus desk payload has no location; 5 wrong passphrases → lockout; access-log chain valid |
| Test suite | **150+ pytest tests** (crypto, vault, activation, disclosure, outbox, engine, web, hygiene) |

Charts: [threshold trade-off](charts/01_threshold_tradeoff.png) ·
[detection by scenario](charts/02_detection_by_scenario.png) ·
[tamper detection](charts/03_tamper_detection.png) ·
[latency](charts/04_latency.png) ·
[model vs baseline](charts/05_model_vs_baseline.png) ·
[coefficients](charts/06_model_coefficients.png) ·
[architecture](charts/07_architecture.png)

## Repository layout

```
witnessseal/
  crypto.py        scrypt KDF, AES-256-GCM, Ed25519, key wrapping
  vault.py         encrypted evidence chain, Merkle anchors, tamper modes, disk store
  simulator.py     synthetic journey-signal generator (7 normal, 5 distress archetypes)
  assessment.py    logistic model, threshold selection, metrics, rule baseline
  activation.py    discreet methods, grace window, cancel code, decoy screens
  responders.py    authorised recipients, scopes, minimum-necessary payload builder
  transport.py     simulated network (online/offline, latency, packet loss, dedupe)
  outbox.py        store-and-forward queue with delivery states and encrypted snapshot
  access.py        roles, lockout, hash-chained access log
  report.py        incident chronology -> Markdown / HTML
  engine.py        WitnessSeal coordinator
  cli.py           demo | verify | study | serve
  web.py           Flask API for the dashboard
  templates/dashboard.html   single-page dashboard (no CDN)
  study.py         benchmark runner -> out/results.json, out/report.md
  charts.py        figures and architecture diagram
tests/             150+ pytest tests
docs/              technical report, architecture, evaluation, demo script, presentation, disclosures, screenshots
charts/            generated figures (PNG)
out/               generated results, benchmark report, demo transcript, incident report, demo vault
scripts/           screenshot_demo.py (Playwright walkthrough + layout checks)
```

## Limitations (read these)

* **Synthetic data only.** The 99 % assessment scores show that the method separates the *modelled* physics-free
  scenario distributions, not that it works on real phones. Real accelerometer, GPS and audio signals are noisier
  and the archetypes here are hand-designed; a field pilot with consented participants is the next step.
* **Simulated components.** The "on-device audio event score" and "safe phrase" keyword spotter are simulated
  values, not a trained audio model. The network, recipients and delivery receipts are simulated in-process.
  Evidence "audio" is a deterministic placeholder blob, not a recording.
* **Not a legal instrument.** The incident report is a user-controlled chronology. It does not claim automatic
  admissibility, does not identify anyone and is not a substitute for a police report or a court process.
* **No guaranteed response.** Alerts go to the contacts the user chose. Delivery can be delayed or fail (battery,
  no signal for a long time); the app shows pending delivery but cannot promise anyone will come.
* **Deliberately narrow sensing.** Proximity to others, face recognition and offender identification are not
  implemented by design. The assessment can prompt when nothing is wrong (5.5 % of normal journeys in the
  benchmark) — that is why a prompt is only a check-in question, never an alert.
* **Retention shredding** rebuilds the chain around the shredded records and keeps their old hashes in a
  tombstone; it removes content, not the fact that a record existed.
* **Latency numbers** are from the x86 benchmark machine, not from mobile hardware.

## Attribution & disclosures

* **Pre-existing work: none.** WitnessSeal was written from scratch during the hackathon window; no earlier
  project code, templates or datasets were reused.
* **AI assistance.** The source code, tests, documentation and benchmark scripts were written with an AI coding
  assistant (Claude, via the assistant Pickle) under the entrant's direction and review. Every number in this
  repository comes from running the included code; nothing was estimated by the assistant.
* **Third-party software** (open-source libraries, used as dependencies, not copied into the repository):
  Python 3.12 standard library (PSF), `cryptography` (Apache-2.0 / BSD), Flask (BSD-3-Clause), NumPy (BSD-3),
  scikit-learn (BSD-3), matplotlib (PSF-based), joblib (BSD-3), pytest (MIT), Playwright (Apache-2.0, used only
  to take the screenshots). No source code from these projects is vendored.
* **Datasets.** No external dataset. All journeys, signals, recipients, audio stubs and incidents are synthetic
  and generated by `witnessseal/simulator.py` and `witnessseal/web.py`.
* **Real people, locations and services.** None. Recipient names are labelled "(fictional)". No real emergency
  service, phone number, SMS gateway or map provider was contacted. The demo location is a rounded point in
  central Seoul used only as a synthetic example.

See [docs/DISCLOSURES.md](docs/DISCLOSURES.md) for details.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Park Hae Yong.

**Personal data:** no school name, department, phone number, e-mail address, postal address or student number
appears in any file. The entrant is written as **Park Hae Yong** throughout.

## Documents

* [docs/TECHNICAL_REPORT.md](docs/TECHNICAL_REPORT.md) — problem, users, constraints, design, key decisions, data provenance, validation, deployment
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data flow, key management, threat model, role boundaries
* [docs/EVALUATION.md](docs/EVALUATION.md) — measurement definitions, methodology, results, known failure cases
* [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) — normal workflow, distress event, outage, alteration attempt, cancellation
* [docs/PRESENTATION.md](docs/PRESENTATION.md) — 12-slide presentation outline with speaker notes
* [docs/DISCLOSURES.md](docs/DISCLOSURES.md) — attribution and disclosures
* [docs/ABSTRACT.md](docs/ABSTRACT.md) — 350-word abstract
