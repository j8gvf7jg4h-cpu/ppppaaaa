"""Charts for WitnessSeal: benchmark figures and the architecture diagram."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

from .assessment import binary_metrics
from .simulator import generate_dataset, to_matrix

BLUE = "#1c4ed8"
TEAL = "#0e7c66"
RED = "#c0392b"
AMBER = "#b7791f"
INK = "#13233c"
MUTED = "#5a6b85"
GRID = "#dce4f0"


def _style(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#b9c6dd")
    ax.spines["bottom"].set_color("#b9c6dd")
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def chart_tradeoff(results: dict, path: Path) -> None:
    from .engine import get_default_model

    a = results["assessment"]
    seed = a["seed"]
    ds = generate_dataset(seed=seed)
    model = get_default_model(seed)
    tx, ty = to_matrix(ds["test"])
    probs = model.clf.predict_proba(model.scaler.transform(tx))[:, 1]
    thresholds = np.concatenate([np.linspace(0.02, 0.9, 60), [0.95]])
    prec, rec, fpr = [], [], []
    for t in thresholds:
        m = binary_metrics(ty, probs, float(t))
        prec.append(m["precision"])
        rec.append(m["recall"])
        fpr.append(m["false_positive_rate"])
    fig, ax = plt.subplots(figsize=(8.6, 4.6), dpi=150)
    ax.plot(thresholds, prec, color=BLUE, lw=2, label="Precision")
    ax.plot(thresholds, rec, color=TEAL, lw=2, label="Recall (distress checkpoints)")
    ax.plot(thresholds, fpr, color=RED, lw=2, label="False-positive rate (normal checkpoints)")
    ax.axvline(a["threshold"], color=AMBER, ls="--", lw=1.5)
    ax.annotate(f"deployed threshold = {a['threshold']:.3f}", xy=(a["threshold"], 0.55), xytext=(a["threshold"] + 0.09, 0.62), fontsize=9, color=AMBER)
    ax.set_xlabel("Decision threshold on the contextual model probability", color=INK)
    ax.set_ylabel("Score", color=INK)
    ax.set_title("WitnessSeal contextual assessment — threshold trade-off (held-out test, synthetic)", color=INK, fontsize=11.5)
    ax.set_ylim(-0.02, 1.03)
    ax.set_xlim(0.02, 0.95)
    _style(ax)
    ax.legend(frameon=False, fontsize=8.5, loc="center right")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_detection_by_scenario(results: dict, path: Path) -> None:
    a = results["assessment"]
    pd_ = a["per_distress_archetype"]
    pn = a["per_normal_archetype"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.4), dpi=150, gridspec_kw={"width_ratios": [1.15, 1]})
    labels = [d["label"] for d in pd_.values()]
    vals = [d["recall"] for d in pd_.values()]
    y = np.arange(len(labels))
    ax1.barh(y, vals, color=TEAL)
    ax1.set_yticks(y, labels, fontsize=8.5)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 1.08)
    for i, v in enumerate(vals):
        ax1.text(v + 0.01, i, f"{v:.2f}", va="center", fontsize=8.5, color=INK)
    ax1.set_title("Recall on simulated distress archetypes", color=INK, fontsize=10.5)
    ax1.set_xlabel("Recall", color=INK)
    _style(ax1)
    ax1.grid(axis="x", color=GRID)
    ax1.grid(axis="y", visible=False)

    labels2 = [d["label"] for d in pn.values()]
    vals2 = [d["prompt_rate"] for d in pn.values()]
    y2 = np.arange(len(labels2))
    ax2.barh(y2, vals2, color=BLUE)
    ax2.set_yticks(y2, labels2, fontsize=8.5)
    ax2.invert_yaxis()
    top = max(vals2 + [0.01]) * 1.35
    ax2.set_xlim(0, max(0.05, top))
    for i, v in enumerate(vals2):
        ax2.text(v + top * 0.01, i, f"{v:.1%}", va="center", fontsize=8.5, color=INK)
    ax2.set_title("Check-in prompt rate on normal-life hard cases", color=INK, fontsize=10.5)
    ax2.set_xlabel("Share of checkpoints that raise a prompt", color=INK)
    _style(ax2)
    ax2.grid(axis="x", color=GRID)
    ax2.grid(axis="y", visible=False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_tamper(results: dict, path: Path) -> None:
    t = results["tamper"]
    items = list(t["modes"].items())
    labels = [d["label"] for _, d in items]
    rates = [d["detection_rate"] for _, d in items]
    y = np.arange(len(labels))
    fig, ax = plt.subplots(figsize=(8.8, 4.6), dpi=150)
    colors = [TEAL if r >= 1.0 else (AMBER if r >= 0.5 else RED) for r in rates]
    ax.barh(y, rates, color=colors)
    ax.set_yticks(y, labels, fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.12)
    for i, (_, d) in enumerate(items):
        ax.text(d["detection_rate"] + 0.012, i, f"{d['detected']}/{d['trials']}", va="center", fontsize=8.5, color=INK)
    ax.set_title(f"Tamper detection — {t['total_detected']}/{t['total_trials']} altered vaults flagged ({t['detection_rate_overall']:.0%})", color=INK, fontsize=11)
    ax.set_xlabel("Detection rate", color=INK)
    _style(ax)
    ax.grid(axis="x", color=GRID)
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_latency(results: dict, path: Path) -> None:
    l = results["latency"]
    rows = [
        ("Passphrase → master key (scrypt)", l["kdf_unlock_ms"]["mean"]),
        ("Seal one 4 KiB record (AES-GCM + SHA-256 + Ed25519)", l["seal_record_4KiB_ms"]["mean"]),
        ("Open one 4 KiB record", l["open_record_4KiB_ms"]["mean"]),
        ("Verify one record (hash + signature + link)", l["verify_chain_ms"]["per_record"]),
        ("Merkle root of 200 records", l["merkle_root_200_ms"]["mean"]),
        ("Merkle proof build + verify", l["merkle_proof_build_and_verify_ms"]["mean"]),
    ]
    labels = [r[0] for r in rows]
    vals = [r[1] for r in rows]
    fig, ax = plt.subplots(figsize=(9.2, 4.2), dpi=150)
    colors = [AMBER, TEAL, TEAL, BLUE, BLUE, BLUE]
    y = np.arange(len(labels))
    ax.barh(y, vals, color=colors)
    ax.set_xscale("log")
    ax.set_yticks(y, labels, fontsize=8.5)
    ax.invert_yaxis()
    for i, v in enumerate(vals):
        ax.text(v * 1.12, i, f"{v:.3f} ms" if v < 1 else f"{v:.2f} ms", va="center", fontsize=8.5, color=INK)
    ax.set_title("Measured latency on the benchmark machine (log scale; not phone hardware)", color=INK, fontsize=11)
    ax.set_xlabel("Milliseconds (log)", color=INK)
    ax.set_xlim(min(vals) * 0.5, max(vals) * 6)
    _style(ax)
    ax.grid(axis="x", color=GRID)
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_model_vs_baseline(results: dict, path: Path) -> None:
    a = results["assessment"]
    tm, bl = a["test"], a["baseline_rule"]
    metrics = ["precision", "recall", "f1", "accuracy", "false_positive_rate"]
    labels = ["Precision", "Recall", "F1", "Accuracy", "False-positive rate"]
    x = np.arange(len(metrics))
    w = 0.36
    fig, ax = plt.subplots(figsize=(8.6, 4.2), dpi=150)
    ax.bar(x - w / 2, [tm[m] for m in metrics], w, color=TEAL, label="Contextual model")
    ax.bar(x + w / 2, [bl[m] for m in metrics], w, color="#94a3b8", label="Single-signal rule baseline")
    for i, m in enumerate(metrics):
        ax.text(i - w / 2, tm[m] + 0.015, f"{tm[m]:.2f}", ha="center", fontsize=8, color=INK)
        ax.text(i + w / 2, bl[m] + 0.015, f"{bl[m]:.2f}", ha="center", fontsize=8, color=MUTED)
    ax.set_xticks(x, labels, fontsize=8.5)
    ax.set_ylim(0, 1.12)
    ax.set_title("Contextual assessment vs rule baseline — held-out test (synthetic)", color=INK, fontsize=11)
    ax.legend(frameon=False, fontsize=8.5, loc="lower right")
    _style(ax)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_coefficients(results: dict, path: Path) -> None:
    coefs = results["assessment"]["coefficients"]
    labels = [c["label"] for c in coefs]
    vals = [c["coefficient"] for c in coefs]
    fig, ax = plt.subplots(figsize=(8.4, 4.2), dpi=150)
    y = np.arange(len(labels))
    ax.barh(y, vals, color=[TEAL if v > 0 else RED for v in vals])
    ax.set_yticks(y, labels, fontsize=8.5)
    ax.invert_yaxis()
    ax.axvline(0, color="#94a3b8", lw=0.8)
    ax.set_title("Logistic model coefficients (standardised features) — what drives a check-in prompt", color=INK, fontsize=10.5)
    ax.set_xlabel("Coefficient", color=INK)
    _style(ax)
    ax.grid(axis="x", color=GRID)
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def make_architecture_diagram(path: Path) -> None:
    fig, ax = plt.subplots(figsize=(15, 9.4), dpi=150)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 62)
    ax.axis("off")

    def box(x, y, w, h, title, body="", edge=BLUE, face="#f3f7ff", tsize=9.6, bsize=7.5):
        p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.25,rounding_size=1.2", linewidth=1.6, edgecolor=edge, facecolor=face)
        ax.add_patch(p)
        ax.text(x + w / 2, y + h - 1.5, title, ha="center", va="top", fontsize=tsize, color=INK, fontweight="bold")
        if body:
            ax.text(x + w / 2, y + h - 4.4, body, ha="center", va="top", fontsize=bsize, color=MUTED, linespacing=1.4)

    def arrow(x1, y1, x2, y2, color=MUTED, rad=0.0, ls="-"):
        a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13, linewidth=1.6, color=color, connectionstyle=f"arc3,rad={rad}", linestyle=ls)
        ax.add_patch(a)

    ax.text(50, 61.5, "WitnessSeal — architecture", ha="center", va="top", fontsize=14, color=INK, fontweight="bold")
    ax.text(50, 58.6, "PS-05: women safety, threat detection and emergency evidence preservation · everything stays on the device until the user activates, and only the minimum necessary fields reach the authorised recipients.",
            ha="center", va="top", fontsize=8.4, color=MUTED)

    # Row 1
    box(2, 45, 21, 11, "1 · Permitted signals", "route deviation · stationary time\nacceleration · on-device audio event\ncheck-in overdue · night flag\nno proximity signal · synthetic in demo", edge=TEAL, face="#eef9f5")
    box(25, 45, 21, 11, "2 · Contextual assessment", "on-device logistic model (10 features)\n“possible distress” + top signals\nnever a conclusion of wrongdoing", edge=TEAL, face="#eef9f5")
    box(48, 45, 21, 11, "3 · Discreet check-in", "“Are you OK?” prompt only\nOK → closed, nothing sent\nhelp → arm alert (user-controlled)", edge=TEAL, face="#eef9f5")
    box(71, 45, 25, 11, "4 · Activation + grace window", "triple-tap · duress PIN (decoy screen)\nsafe phrase · accessibility fallback\n15 s grace → cancel code → false alarm", edge=BLUE, face="#f3f7ff")

    arrow(23.4, 50.5, 24.6, 50.5)
    arrow(46.4, 50.5, 47.6, 50.5)
    arrow(69.4, 50.5, 70.6, 50.5)

    # Row 2
    box(2, 28, 17.5, 11, "5 · Incident record", "incident ref (WS-…), status\nevent timeline\nuser-controlled chronology", edge=BLUE)
    box(21.5, 28, 21, 11, "6 · Minimum disclosure", "per-recipient scope + consent\nalert + coarse location (250–1000 m grid)\ntime if allowed\nnever evidence or exact track", edge=BLUE)
    box(45, 28, 17.5, 11, "7 · Encrypted outbox", "QUEUED → SENT → DELIVERED → ACK\nidempotent message_id\nencrypted at rest (AES-GCM)", edge=AMBER, face="#fffaf0")
    box(65, 28, 14, 11, "8 · Transport", "simulated network\nonline / offline ↔ reconnect\nlatency · 20% packet loss", edge=AMBER, face="#fffaf0")
    box(81.5, 28, 16.5, 11, "9 · Authorised recipients", "flatmate · sister · campus desk\nneighbour (fictional contacts)\nacknowledgement → chronology", edge=TEAL, face="#eef9f5")

    arrow(83.5, 45.0, 10.8, 39.4, color=MUTED, rad=0.05)
    arrow(19.7, 33.5, 21.3, 33.5)
    arrow(42.7, 33.5, 44.7, 33.5)
    arrow(62.7, 33.5, 64.7, 33.5)
    arrow(79.2, 33.5, 81.2, 33.5)

    # Down into the vault band
    arrow(10.8, 28.0, 10.8, 25.8)
    arrow(89.8, 28.0, 89.8, 25.8)
    arrow(34.0, 28.0, 34.0, 25.8)

    # Band
    box(2, 4.6, 96, 20.8, "10 · Encrypted evidence vault (local) — key-separated, tamper-evident, retention-controlled", "", edge=BLUE, face="#f6f8ff", tsize=10.6)

    box(4, 7.0, 21, 12.5, "Crypto layer", "scrypt → master key\nAES-256-GCM data key (DEK)\nEd25519 signing key (separate)\neach key wrapped individually", edge=BLUE, face="#ffffff", tsize=9.2, bsize=7.4)
    box(27, 7.0, 23, 12.5, "Ledger", "record: header + nonce + ciphertext\n+ SHA-256 record hash + prev_hash\n+ Ed25519 signature + seq\nanchor: signed Merkle root", edge=BLUE, face="#ffffff", tsize=9.2, bsize=7.4)
    box(52, 7.0, 21, 12.5, "Verification", "verify chain, signatures, anchors\ndetects edit, delete, reorder,\nreplay, truncation, re-hash attack\nMerkle inclusion proof for a record", edge=BLUE, face="#ffffff", tsize=9.2, bsize=7.4)
    box(75, 7.0, 21, 12.5, "Retention & access", "retention 7 / 30 / 90 days → shred\n+ tombstone keeps old hashes\nroles: owner · responder · auditor\ntamper-evident access log", edge=BLUE, face="#ffffff", tsize=9.2, bsize=7.4)

    # Report (below the band)
    box(28, 0.1, 44, 3.5, "11 · Incident report (Markdown / HTML) — chronology + integrity proof + disclaimer", "", edge=TEAL, face="#eef9f5", tsize=8.8)
    arrow(50, 4.6, 50, 3.7, color=TEAL)

    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def make_all_charts(results: dict, charts_dir: str | Path) -> None:
    charts_dir = Path(charts_dir)
    charts_dir.mkdir(parents=True, exist_ok=True)
    chart_tradeoff(results, charts_dir / "01_threshold_tradeoff.png")
    chart_detection_by_scenario(results, charts_dir / "02_detection_by_scenario.png")
    chart_tamper(results, charts_dir / "03_tamper_detection.png")
    chart_latency(results, charts_dir / "04_latency.png")
    chart_model_vs_baseline(results, charts_dir / "05_model_vs_baseline.png")
    chart_coefficients(results, charts_dir / "06_model_coefficients.png")
    make_architecture_diagram(charts_dir / "07_architecture.png")
