"""Shared pytest fixtures for WitnessSeal."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from witnessseal.clock import ManualClock  # noqa: E402
from witnessseal.engine import WitnessSeal, get_default_model  # noqa: E402


@pytest.fixture(scope="session")
def model():
    return get_default_model(20261224)


@pytest.fixture
def clock():
    return ManualClock()


@pytest.fixture
def eng(clock, model):
    return WitnessSeal(clock=clock, seed=20261224, model=model)


@pytest.fixture
def dispatched(eng):
    """An engine with a distress journey and a dispatched alert to 4 recipients."""
    eng.start_journey("distress")
    eng.activate("triple_tap")
    eng.advance(16)
    return eng


@pytest.fixture
def offline_queued(eng):
    eng.start_journey("distress")
    eng.set_network(False)
    eng.activate("safe_phrase")
    eng.advance(16)
    return eng
