"""Synthetic journey-signal simulator for WitnessSeal.

Every number in this module is generated from the probability distributions
below.  No real person, real location, real recording or real emergency
service is involved.  The distributions are deliberately overlapping: normal
journeys include hard cases (waiting at a bus stop, a road-work detour, a
loud street, a night walk, GPS signal loss) so that the contextual assessment
cannot pass by simply thresholding one signal.
"""

from __future__ import annotations

from typing import Iterator

import numpy as np

FEATURES = [
    "route_deviation_m",
    "stop_duration_s",
    "accelerometer_peak_g",
    "audio_event_score",
    "checkin_overdue_s",
    "is_night",
    "speed_cv",
    "stationary_fraction",
    "sudden_stop",
    "direction_reversals",
]

FEATURE_INFO = {
    "route_deviation_m": {"label": "Route deviation", "unit": "m"},
    "stop_duration_s": {"label": "Stationary period", "unit": "s"},
    "accelerometer_peak_g": {"label": "Peak acceleration", "unit": "g"},
    "audio_event_score": {"label": "On-device audio event score", "unit": "0-1"},
    "checkin_overdue_s": {"label": "Check-in overdue", "unit": "s"},
    "is_night": {"label": "Night-time", "unit": "0/1"},
    "speed_cv": {"label": "Speed variability", "unit": "CV"},
    "stationary_fraction": {"label": "Share of window stationary", "unit": "0-1"},
    "sudden_stop": {"label": "Sudden stop", "unit": "0/1"},
    "direction_reversals": {"label": "Direction reversals", "unit": "count"},
}

#: Normal-life situations that must NOT be treated as evidence of wrongdoing.
NORMAL_ARCHETYPES = [
    "normal_commute",
    "normal_wait",
    "normal_detour",
    "normal_jog",
    "normal_noisy",
    "normal_night_walk",
    "normal_gps_signal_loss",
]

#: Five simulated distress patterns.  A "label" is a simulation label only;
#: WitnessSeal never concludes that a wrongdoing occurred.
DISTRESS_ARCHETYPES = [
    "distress_forced_stop",
    "distress_off_route_followed",
    "distress_audio_event",
    "distress_missed_checkin",
    "distress_night_isolated_stop",
]

ARCHETYPE_LABELS = {
    "normal_commute": "Normal commute",
    "normal_wait": "Normal wait (bus stop / lights)",
    "normal_detour": "Normal detour (road works)",
    "normal_jog": "Normal jog / run",
    "normal_noisy": "Normal loud street / music",
    "normal_night_walk": "Normal night walk home",
    "normal_gps_signal_loss": "Normal GPS signal loss",
    "distress_forced_stop": "Simulated forced stop",
    "distress_off_route_followed": "Simulated off-route following",
    "distress_audio_event": "Simulated audio distress event",
    "distress_missed_checkin": "Simulated missed check-in",
    "distress_night_isolated_stop": "Simulated isolated night stop",
}


def _u(rng, lo, hi):
    return float(rng.uniform(lo, hi))


def _beta(rng, a, b):
    return float(rng.beta(a, b))


def _bern(rng, p):
    return int(rng.random() < p)


def sample_window(archetype: str, rng: np.random.Generator) -> dict:
    """Draw one 60-second assessment checkpoint for the given archetype."""
    if archetype == "normal_commute":
        f = dict(
            route_deviation_m=min(60.0, float(rng.lognormal(1.8, 0.5))),
            stop_duration_s=_u(rng, 0, 45),
            accelerometer_peak_g=_u(rng, 1.0, 1.45),
            audio_event_score=_beta(rng, 1.2, 9),
            checkin_overdue_s=0.0 if rng.random() < 0.9 else _u(rng, 5, 60),
            is_night=_bern(rng, 0.2),
            speed_cv=_u(rng, 0.12, 0.45),
            stationary_fraction=_u(rng, 0.1, 0.55),
            sudden_stop=_bern(rng, 0.10),
            direction_reversals=int(rng.integers(0, 2)),
        )
    elif archetype == "normal_wait":
        f = dict(
            route_deviation_m=min(60.0, float(rng.lognormal(1.7, 0.5))),
            stop_duration_s=_u(rng, 45, 240),
            accelerometer_peak_g=_u(rng, 1.0, 1.4),
            audio_event_score=_beta(rng, 1.2, 7),
            checkin_overdue_s=0.0,
            is_night=_bern(rng, 0.35),
            speed_cv=_u(rng, 0.05, 0.25),
            stationary_fraction=_u(rng, 0.6, 0.95),
            sudden_stop=_bern(rng, 0.05),
            direction_reversals=0,
        )
    elif archetype == "normal_detour":
        f = dict(
            route_deviation_m=_u(rng, 70, 160),
            stop_duration_s=_u(rng, 0, 60),
            accelerometer_peak_g=_u(rng, 1.0, 1.45),
            audio_event_score=_beta(rng, 1.2, 9),
            checkin_overdue_s=0.0,
            is_night=_bern(rng, 0.25),
            speed_cv=_u(rng, 0.12, 0.45),
            stationary_fraction=_u(rng, 0.1, 0.5),
            sudden_stop=_bern(rng, 0.1),
            direction_reversals=int(rng.integers(0, 3)),
        )
    elif archetype == "normal_jog":
        f = dict(
            route_deviation_m=min(60.0, float(rng.lognormal(1.8, 0.4))),
            stop_duration_s=_u(rng, 0, 20),
            accelerometer_peak_g=_u(rng, 1.2, 1.7),
            audio_event_score=_beta(rng, 1.5, 7),
            checkin_overdue_s=0.0 if rng.random() < 0.85 else _u(rng, 5, 30),
            is_night=_bern(rng, 0.15),
            speed_cv=_u(rng, 0.10, 0.35),
            stationary_fraction=_u(rng, 0.0, 0.15),
            sudden_stop=_bern(rng, 0.15),
            direction_reversals=int(rng.integers(0, 3)),
        )
    elif archetype == "normal_noisy":
        f = dict(
            route_deviation_m=min(60.0, float(rng.lognormal(1.8, 0.5))),
            stop_duration_s=_u(rng, 0, 60),
            accelerometer_peak_g=_u(rng, 1.0, 1.5),
            audio_event_score=_u(rng, 0.45, 0.95),
            checkin_overdue_s=0.0 if rng.random() < 0.92 else _u(rng, 5, 40),
            is_night=_bern(rng, 0.4),
            speed_cv=_u(rng, 0.1, 0.4),
            stationary_fraction=_u(rng, 0.05, 0.5),
            sudden_stop=_bern(rng, 0.1),
            direction_reversals=int(rng.integers(0, 2)),
        )
    elif archetype == "normal_night_walk":
        f = dict(
            route_deviation_m=min(60.0, float(rng.lognormal(1.8, 0.5))),
            stop_duration_s=_u(rng, 0, 90),
            accelerometer_peak_g=_u(rng, 1.0, 1.45),
            audio_event_score=_beta(rng, 1.2, 9),
            checkin_overdue_s=0.0 if rng.random() < 0.9 else _u(rng, 5, 60),
            is_night=1,
            speed_cv=_u(rng, 0.1, 0.4),
            stationary_fraction=_u(rng, 0.05, 0.5),
            sudden_stop=_bern(rng, 0.08),
            direction_reversals=int(rng.integers(0, 2)),
        )
    elif archetype == "normal_gps_signal_loss":
        f = dict(
            route_deviation_m=_u(rng, 40, 110),
            stop_duration_s=_u(rng, 0, 30),
            accelerometer_peak_g=_u(rng, 1.0, 1.4),
            audio_event_score=_beta(rng, 1.2, 9),
            checkin_overdue_s=0.0,
            is_night=_bern(rng, 0.3),
            speed_cv=_u(rng, 0.1, 0.4),
            stationary_fraction=_u(rng, 0.05, 0.4),
            sudden_stop=_bern(rng, 0.05),
            direction_reversals=int(rng.integers(0, 3)),
        )
    elif archetype == "distress_forced_stop":
        f = dict(
            route_deviation_m=_u(rng, 40, 220),
            stop_duration_s=_u(rng, 60, 600),
            accelerometer_peak_g=_u(rng, 1.7, 3.2),
            audio_event_score=_beta(rng, 2, 3),
            checkin_overdue_s=0.0 if rng.random() < 0.7 else _u(rng, 5, 90),
            is_night=_bern(rng, 0.45),
            speed_cv=_u(rng, 0.35, 0.9),
            stationary_fraction=_u(rng, 0.55, 0.95),
            sudden_stop=1 if rng.random() < 0.95 else 0,
            direction_reversals=int(rng.integers(0, 3)),
        )
    elif archetype == "distress_off_route_followed":
        f = dict(
            route_deviation_m=_u(rng, 100, 450),
            stop_duration_s=_u(rng, 20, 180),
            accelerometer_peak_g=_u(rng, 1.1, 2.0),
            audio_event_score=_beta(rng, 1.5, 4),
            checkin_overdue_s=_u(rng, 0, 120),
            is_night=_bern(rng, 0.4),
            speed_cv=_u(rng, 0.3, 0.8),
            stationary_fraction=_u(rng, 0.2, 0.7),
            sudden_stop=_bern(rng, 0.4),
            direction_reversals=int(rng.integers(0, 4)),
        )
    elif archetype == "distress_audio_event":
        f = dict(
            route_deviation_m=_u(rng, 20, 140),
            stop_duration_s=_u(rng, 30, 300),
            accelerometer_peak_g=_u(rng, 1.2, 2.4),
            audio_event_score=_u(rng, 0.65, 0.99),
            checkin_overdue_s=_u(rng, 0, 60),
            is_night=_bern(rng, 0.6),
            speed_cv=_u(rng, 0.25, 0.7),
            stationary_fraction=_u(rng, 0.3, 0.8),
            sudden_stop=_bern(rng, 0.5),
            direction_reversals=int(rng.integers(0, 3)),
        )
    elif archetype == "distress_missed_checkin":
        f = dict(
            route_deviation_m=_u(rng, 30, 220),
            stop_duration_s=_u(rng, 150, 900),
            accelerometer_peak_g=_u(rng, 1.0, 1.7),
            audio_event_score=_beta(rng, 1.2, 6),
            checkin_overdue_s=_u(rng, 150, 900),
            is_night=_bern(rng, 0.35),
            speed_cv=_u(rng, 0.15, 0.5),
            stationary_fraction=_u(rng, 0.6, 0.95),
            sudden_stop=_bern(rng, 0.2),
            direction_reversals=int(rng.integers(0, 2)),
        )
    elif archetype == "distress_night_isolated_stop":
        f = dict(
            route_deviation_m=_u(rng, 60, 260),
            stop_duration_s=_u(rng, 300, 1200),
            accelerometer_peak_g=_u(rng, 1.0, 1.6),
            audio_event_score=_u(rng, 0.15, 0.65),
            checkin_overdue_s=_u(rng, 0, 120),
            is_night=1,
            speed_cv=_u(rng, 0.1, 0.4),
            stationary_fraction=_u(rng, 0.7, 0.98),
            sudden_stop=_bern(rng, 0.3),
            direction_reversals=int(rng.integers(0, 2)),
        )
    else:  # pragma: no cover - programmer error
        raise ValueError(f"unknown archetype: {archetype}")

    features = {k: float(f[k]) for k in FEATURES}
    label = 0 if archetype.startswith("normal_") else 1
    return {"archetype": archetype, "label": label, "features": features}


def _draw_split(rng: np.random.Generator, n: int, normal_fraction: float = 0.5) -> list[dict]:
    n_normal = int(round(n * normal_fraction))
    n_distress = n - n_normal
    out: list[dict] = []
    for i in range(n_normal):
        out.append(sample_window(NORMAL_ARCHETYPES[i % len(NORMAL_ARCHETYPES)], rng))
    for i in range(n_distress):
        out.append(sample_window(DISTRESS_ARCHETYPES[i % len(DISTRESS_ARCHETYPES)], rng))
    order = rng.permutation(len(out))
    return [out[i] for i in order]


def generate_dataset(seed: int = 20261224, n_train: int = 2400, n_val: int = 1200, n_test: int = 1200) -> dict:
    """Return ``{"train": [...], "val": [...], "test": [...]}`` of sampled checkpoints."""
    rng = np.random.default_rng(seed)
    return {
        "train": _draw_split(rng, n_train, 0.55),
        "val": _draw_split(rng, n_val, 0.55),
        "test": _draw_split(rng, n_test, 0.5),
        "seed": seed,
    }


def to_matrix(samples: list[dict]) -> tuple[np.ndarray, np.ndarray]:
    x = np.array([[s["features"][k] for k in FEATURES] for s in samples], dtype=float)
    y = np.array([s["label"] for s in samples], dtype=int)
    return x, y


def generate_journeys(seed: int = 7, n_normal: int = 200, n_distress: int = 200, checkpoints: int = 6) -> dict:
    """Journey-level evaluation sets.

    A normal journey is six normal checkpoints; a distress journey is six
    checkpoints of which at least two are drawn from the distress archetypes.
    """
    rng = np.random.default_rng(seed)
    normal: list[list[dict]] = []
    for _ in range(n_normal):
        normal.append([sample_window(NORMAL_ARCHETYPES[int(rng.integers(0, len(NORMAL_ARCHETYPES)))], rng) for _ in range(checkpoints)])
    distress: list[list[dict]] = []
    for _ in range(n_distress):
        seq = [sample_window(NORMAL_ARCHETYPES[int(rng.integers(0, len(NORMAL_ARCHETYPES)))], rng) for _ in range(checkpoints)]
        k = int(rng.integers(2, checkpoints + 1))
        positions = rng.choice(checkpoints, size=k, replace=False)
        for pos in positions:
            seq[int(pos)] = sample_window(DISTRESS_ARCHETYPES[int(rng.integers(0, len(DISTRESS_ARCHETYPES)))], rng)
        distress.append(seq)
    return {"normal": normal, "distress": distress}


def signals_for_display(features: dict) -> list[dict]:
    """Human-readable signal tiles for the demo UI."""
    out = []
    for k in FEATURES:
        info = FEATURE_INFO[k]
        v = features[k]
        if k == "is_night" or k == "sudden_stop":
            shown = "yes" if v >= 0.5 else "no"
        elif info["unit"] in ("0-1", "CV"):
            shown = f"{v:.2f}"
        elif info["unit"] == "count":
            shown = f"{int(round(v))}"
        else:
            shown = f"{v:.0f} {info['unit']}"
        out.append({"key": k, "label": info["label"], "value": shown, "raw": v})
    return out
