import numpy as np
import pytest

from witnessseal.assessment import (
    MODEL_VERSION,
    PROMPT_TEXT,
    Assessment,
    DistressModel,
    binary_metrics,
    rule_baseline,
    select_threshold,
)
from witnessseal.simulator import (
    DISTRESS_ARCHETYPES,
    FEATURES,
    NORMAL_ARCHETYPES,
    generate_dataset,
    sample_window,
    signals_for_display,
    to_matrix,
)


def small_dataset(seed=3, n=360):
    return generate_dataset(seed=seed, n_train=n, n_val=n, n_test=n)


def test_simulator_feature_set_and_labels():
    rng = np.random.default_rng(0)
    for arch in NORMAL_ARCHETYPES:
        s = sample_window(arch, rng)
        assert s["label"] == 0 and set(s["features"]) == set(FEATURES)
        assert all(isinstance(v, float) for v in s["features"].values())
    for arch in DISTRESS_ARCHETYPES:
        s = sample_window(arch, rng)
        assert s["label"] == 1 and set(s["features"]) == set(FEATURES)


def test_simulator_is_deterministic_for_seed():
    a = sample_window("normal_commute", np.random.default_rng(42))
    b = sample_window("normal_commute", np.random.default_rng(42))
    assert a == b


def test_unknown_archetype_raises():
    with pytest.raises(ValueError):
        sample_window("nonsense", np.random.default_rng(0))


def test_dataset_shapes():
    ds = generate_dataset(seed=1, n_train=200, n_val=100, n_test=100)
    assert len(ds["train"]) == 200 and len(ds["val"]) == 100 and len(ds["test"]) == 100
    x, y = to_matrix(ds["test"])
    assert x.shape == (100, len(FEATURES)) and y.shape == (100,)


def test_model_fit_and_probability_range():
    ds = small_dataset()
    m = DistressModel(random_state=1).fit(ds["train"])
    s = ds["test"][0]
    p = m.predict_proba(s["features"])
    assert 0.0 <= p <= 1.0
    assert m.predict_proba_many(ds["test"][:5]).shape == (5,)


def test_unfitted_model_raises():
    with pytest.raises(RuntimeError):
        DistressModel().predict_proba({k: 0.0 for k in FEATURES})


def test_model_separates_synthetic_distress_on_small_set():
    ds = small_dataset()
    m = DistressModel(random_state=1).fit(ds["train"])
    vx, vy = to_matrix(ds["val"])
    vp = m.clf.predict_proba(m.scaler.transform(vx))[:, 1]
    m.threshold = select_threshold(vp, vy, max_fpr=0.05)
    tx, ty = to_matrix(ds["test"])
    tp = m.clf.predict_proba(m.scaler.transform(tx))[:, 1]
    met = binary_metrics(ty, tp, m.threshold)
    assert met["recall"] >= 0.8 and met["precision"] >= 0.8
    assert met["false_positive_rate"] <= 0.08


def test_assess_threshold_semantics_and_prompt():
    ds = small_dataset()
    m = DistressModel(random_state=2).fit(ds["train"])
    m.threshold = 0.5
    f_hi = next(s["features"] for s in ds["test"] if m.predict_proba(s["features"]) >= 0.5)
    a = m.assess(f_hi)
    assert a.flagged and a.band == "possible_distress" and a.prompt == PROMPT_TEXT
    assert "not a conclusion of wrongdoing" in a.prompt
    f_lo = next(s["features"] for s in ds["test"] if m.predict_proba(s["features"]) < 0.5)
    b = m.assess(f_lo)
    assert not b.flagged and b.band == "no_signal" and b.prompt == ""
    assert b.top_signals == []


def test_top_signals_are_positive_and_sorted():
    ds = small_dataset()
    m = DistressModel(random_state=3).fit(ds["train"])
    feats = max(ds["test"], key=lambda s: m.predict_proba(s["features"]))["features"]
    sig = m.top_contributions(feats, k=3)
    assert 1 <= len(sig) <= 3
    assert [s["contribution"] for s in sig] == sorted([s["contribution"] for s in sig], reverse=True)
    assert all(s["contribution"] > 0 for s in sig)


def test_coefficients_sorted_by_magnitude():
    ds = small_dataset()
    m = DistressModel(random_state=4).fit(ds["train"])
    c = m.coefficients()
    assert len(c) == len(FEATURES)
    mags = [abs(x["coefficient"]) for x in c]
    assert mags == sorted(mags, reverse=True)


def test_save_load_roundtrip(tmp_path):
    ds = small_dataset()
    m = DistressModel(random_state=5).fit(ds["train"])
    m.threshold = 0.42
    p = tmp_path / "model.joblib"
    m.save(p)
    m2 = DistressModel.load(p)
    f = ds["test"][0]["features"]
    assert abs(m2.predict_proba(f) - m.predict_proba(f)) < 1e-12
    assert m2.threshold == 0.42


def test_select_threshold_respects_fpr_budget():
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    probs = np.array([0.1, 0.2, 0.35, 0.8, 0.4, 0.6, 0.9, 0.95])
    t = select_threshold(probs, y, max_fpr=0.25)
    # the highest negative is 0.8 → a threshold above 0.8 gives FPR 0; threshold 0.36 also gives FPR 0.25
    assert t <= 0.4 and np.mean(probs[y == 0] >= t) <= 0.25


def test_select_threshold_none_satisfies():
    y = np.array([0, 0, 1, 1])
    probs = np.array([0.99, 0.99, 0.999, 0.999])  # negatives score 0.99 → even t=0.995 has FPR 0
    t = select_threshold(probs, y, max_fpr=0.0)
    assert t > 0.99


def test_binary_metrics_counts():
    y = np.array([0, 0, 1, 1, 1])
    p = np.array([0.1, 0.9, 0.8, 0.2, 0.7])
    m = binary_metrics(y, p, 0.5)
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (2, 1, 1, 1)
    assert m["precision"] == pytest.approx(2 / 3, abs=1e-3)
    assert m["recall"] == pytest.approx(2 / 3, abs=1e-3)
    assert m["false_positive_rate"] == pytest.approx(0.5, abs=1e-3)


def test_rule_baseline_definition():
    base = {k: 0.0 for k in FEATURES}
    assert rule_baseline(base) == 0
    assert rule_baseline({**base, "audio_event_score": 0.9}) == 1
    assert rule_baseline({**base, "route_deviation_m": 150}) == 1
    assert rule_baseline({**base, "checkin_overdue_s": 200}) == 1


def test_assessment_to_dict_fields():
    a = Assessment(probability=0.77, flagged=True, band="possible_distress", top_signals=[{"feature": "x"}], prompt="p")
    d = a.to_dict()
    assert d["probability"] == 0.77 and d["flagged"] is True and d["model_version"] == MODEL_VERSION


def test_signals_for_display_formats():
    rng = np.random.default_rng(1)
    s = sample_window("normal_commute", rng)
    disp = signals_for_display(s["features"])
    assert len(disp) == len(FEATURES)
    by = {d["key"]: d for d in disp}
    assert by["is_night"]["value"] in ("yes", "no")
    assert by["route_deviation_m"]["value"].endswith(" m")
