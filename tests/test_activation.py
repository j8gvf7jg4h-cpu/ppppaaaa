import pytest

from witnessseal.activation import METHOD_INFO, ActivationController, decoy_response
from witnessseal.clock import ManualClock


def make(clock=None, **kw):
    clock = clock or ManualClock()
    return ActivationController(clock, **kw), clock


def test_all_five_methods_exist_with_accessible_fallback():
    assert set(METHOD_INFO) == {"triple_tap", "duress_pin", "safe_phrase", "accessibility_shortcut", "checkin_help"}
    assert METHOD_INFO["accessibility_shortcut"]["fallback"] is True
    assert METHOD_INFO["duress_pin"]["silent"] is True
    assert METHOD_INFO["triple_tap"]["silent"] is True


def test_arm_sets_grace_deadline():
    ctrl, clock = make(grace_s=15)
    a = ctrl.arm("inc_1", "triple_tap")
    assert a.state == "armed" and a.deadline - a.armed_at == 15
    assert ctrl.remaining_s() == 15
    assert not ctrl.due()


def test_arm_is_idempotent_within_grace():
    ctrl, clock = make(grace_s=15)
    a = ctrl.arm("inc_1", "triple_tap")
    clock.advance(5)
    b = ctrl.arm("inc_1", "duress_pin")
    assert b is a and b.deadline - b.armed_at == 15  # countdown not reset
    assert ctrl.remaining_s() == 10


def test_due_after_grace_expires():
    ctrl, clock = make(grace_s=15)
    ctrl.arm("inc_1", "triple_tap")
    clock.advance(14.9)
    assert not ctrl.due()
    clock.advance(0.2)
    assert ctrl.due()


def test_arm_rejects_unknown_method():
    ctrl, _ = make()
    with pytest.raises(ValueError):
        ctrl.arm("inc_1", "shout")


def test_wrong_cancel_pin_keeps_armed_and_counts():
    ctrl, _ = make(cancel_pin="7315")
    ctrl.arm("inc_1", "triple_tap")
    assert ctrl.cancel("0000") is False
    assert ctrl.armed.state == "armed"
    assert ctrl.wrong_cancel_attempts == 1


def test_correct_cancel_pin_cancels():
    ctrl, clock = make(cancel_pin="7315", grace_s=15)
    ctrl.arm("inc_1", "duress_pin")
    clock.advance(3)
    assert ctrl.cancel("7315") is True
    assert ctrl.armed.state == "cancelled"
    assert ctrl.armed.cancel_reason == "user_cancelled_false_alarm"
    assert not ctrl.due()
    assert ctrl.remaining_s() == 0


def test_cancel_after_dispatch_marks_cancelled():
    ctrl, clock = make(cancel_pin="7315", grace_s=5)
    ctrl.arm("inc_1", "triple_tap")
    clock.advance(6)
    ctrl.mark_dispatched()
    assert ctrl.armed.state == "dispatched"
    assert ctrl.cancel("7315") is True
    assert ctrl.armed.state == "cancelled"


def test_mark_dispatched_requires_armed():
    ctrl, _ = make()
    with pytest.raises(RuntimeError):
        ctrl.mark_dispatched()


def test_cancel_without_armed_returns_false():
    ctrl, _ = make()
    assert ctrl.cancel("7315") is False


def test_decoy_responses():
    d = decoy_response("duress_pin")
    assert d["screen"] == "lock_pin_error" and d["message"] == "Incorrect PIN. Try again."
    assert decoy_response("triple_tap")["screen"] == "screen_off"
    assert decoy_response("safe_phrase")["screen"] == "unchanged"
    assert decoy_response("accessibility_shortcut")["screen"] == "unchanged"
    assert decoy_response("checkin_help") is None


def test_clear_resets_state():
    ctrl, _ = make()
    ctrl.arm("inc_1", "triple_tap")
    ctrl.clear()
    assert ctrl.armed is None and ctrl.remaining_s() == 0
