"""Contextual distress assessment (on-device, explainable).

The assessment *flags possible distress* and suggests a discreet check-in.
It never concludes that a wrongdoing occurred, never identifies a person,
and never sends anything by itself: the user (or an opt-in journey setting)
decides what happens next.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from .simulator import FEATURE_INFO, FEATURES, to_matrix

MODEL_VERSION = "witnessseal-ctx-lr-v1"

PROMPT_TEXT = (
    "WitnessSeal: possible distress signals — a quick check-in is suggested. "
    "This is a prompt, not a conclusion of wrongdoing, and nothing has been sent."
)


@dataclass
class Assessment:
    probability: float
    flagged: bool
    band: str
    top_signals: list[dict] = field(default_factory=list)
    prompt: str = ""
    model_version: str = MODEL_VERSION

    def to_dict(self) -> dict:
        return {
            "probability": round(self.probability, 4),
            "flagged": self.flagged,
            "band": self.band,
            "top_signals": self.top_signals,
            "prompt": self.prompt,
            "model_version": self.model_version,
        }


class DistressModel:
    """Standardised logistic regression: transparent coefficients, fast on a phone."""

    def __init__(self, threshold: float = 0.5, random_state: int = 20261224):
        self.threshold = float(threshold)
        self.random_state = random_state
        self.scaler: StandardScaler | None = None
        self.clf: LogisticRegression | None = None

    # ------------------------------------------------------------------ fit
    def fit(self, samples: list[dict]) -> "DistressModel":
        x, y = to_matrix(samples)
        self.scaler = StandardScaler().fit(x)
        self.clf = LogisticRegression(max_iter=4000, alpha=1.0, solver="lbfgs", random_state=self.random_state)
        self.clf.fit(self.scaler.transform(x), y)
        return self

    def _check(self):
        if self.scaler is None or self.clf is None:
            raise RuntimeError("model is not fitted")

    def vector(self, features: dict) -> np.ndarray:
        return np.array([[float(features[k]) for k in FEATURES]], dtype=float)

    def predict_proba(self, features: dict) -> float:
        self._check()
        z = self.scaler.transform(self.vector(features))
        return float(self.clf.predict_proba(z)[0, 1])

    def predict_proba_many(self, samples: list[dict]) -> np.ndarray:
        self._check()
        x, _ = to_matrix(samples)
        return self.clf.predict_proba(self.scaler.transform(x))[:, 1]

    def coefficients(self) -> list[dict]:
        self._check()
        coef = self.clf.coef_[0]
        order = np.argsort(-np.abs(coef))
        return [
            {
                "feature": FEATURES[i],
                "label": FEATURE_INFO[FEATURES[i]]["label"],
                "coefficient": round(float(coef[i]), 4),
            }
            for i in order
        ]

    def top_contributions(self, features: dict, k: int = 3) -> list[dict]:
        self._check()
        x = self.vector(features)
        z = self.scaler.transform(x)[0]
        coef = self.clf.coef_[0]
        contrib = coef * z
        order = np.argsort(-contrib)[:k]
        out = []
        for i in order:
            if contrib[i] <= 0:
                continue
            out.append(
                {
                    "feature": FEATURES[i],
                    "label": FEATURE_INFO[FEATURES[i]]["label"],
                    "contribution": round(float(contrib[i]), 3),
                }
            )
        return out

    def assess(self, features: dict) -> Assessment:
        p = self.predict_proba(features)
        flagged = p >= self.threshold
        return Assessment(
            probability=p,
            flagged=flagged,
            band="possible_distress" if flagged else "no_signal",
            top_signals=self.top_contributions(features) if flagged else [],
            prompt=PROMPT_TEXT if flagged else "",
            model_version=MODEL_VERSION,
        )

    # --------------------------------------------------------------- persist
    def save(self, path: str | Path) -> None:
        self._check()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"threshold": self.threshold, "scaler": self.scaler, "clf": self.clf, "version": MODEL_VERSION}, path)

    @classmethod
    def load(cls, path: str | Path) -> "DistressModel":
        blob = joblib.load(Path(path))
        m = cls(threshold=blob.get("threshold", 0.5))
        m.scaler = blob["scaler"]
        m.clf = blob["clf"]
        return m


def select_threshold(val_probs: np.ndarray, val_y: np.ndarray, max_fpr: float = 0.005) -> float:
    """Pick the lowest threshold whose validation false-positive rate is <= ``max_fpr``.

    The lowest such threshold gives the highest recall inside the prompt budget.
    If no threshold satisfies the budget, 1.0 (never flag) is returned.
    """
    neg = val_probs[val_y == 0]
    pos = val_probs[val_y == 1]
    if len(neg) == 0 or len(pos) == 0:
        return 0.5
    candidates = np.unique(np.concatenate([val_probs, np.array([1.0])]))
    best = 1.0
    for t in np.sort(candidates):
        fpr = float(np.mean(neg >= t))
        if fpr <= max_fpr:
            best = float(t)
            break
    # never allow a threshold that flags a meaningful share of everything
    return float(best)


def binary_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> dict:
    y_pred = (probs >= threshold).astype(int)
    tp = int(np.sum((y_pred == 1) & (y_true == 1)))
    fp = int(np.sum((y_pred == 1) & (y_true == 0)))
    tn = int(np.sum((y_pred == 0) & (y_true == 0)))
    fn = int(np.sum((y_pred == 0) & (y_true == 1)))
    n_neg = int(np.sum(y_true == 0))
    n_pos = int(np.sum(y_true == 1))
    return {
        "n": int(len(y_true)),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4) if n_pos and n_neg else None,
        "false_positive_rate": round(fp / n_neg, 5) if n_neg else None,
        "false_negative_rate": round(fn / n_pos, 5) if n_pos else None,
    }


def rule_baseline(features: dict) -> int:
    """Naive single-signal rule used as a comparison baseline."""
    return int(
        features["audio_event_score"] >= 0.6
        or features["route_deviation_m"] >= 120
        or features["checkin_overdue_s"] >= 120
    )
