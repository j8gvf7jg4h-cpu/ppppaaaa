"""Discreet activation, grace window and false-alarm cancellation.

Design goals taken from PS-05:

* the user stays in control: nothing is ever sent without an activation (or an
  opt-in journey check-in that the user chose to arm);
* activation can be done without openly using the phone (silent gesture,
  duress PIN that looks like a wrong PIN, on-device safe phrase, accessibility
  fallback);
* a short grace window lets the user cancel a mistake before anything leaves
  the phone, and a false alarm can still be cancelled afterwards.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

ACTIVATION_METHODS = [
    "triple_tap",
    "duress_pin",
    "safe_phrase",
    "accessibility_shortcut",
    "checkin_help",
]

METHOD_INFO = {
    "triple_tap": {
        "label": "Triple-tap (discreet gesture)",
        "how": "Three quick presses of the side button (or three taps on the dark lock screen) arm the alert without lighting the screen.",
        "actions": 3,
        "silent": True,
        "fallback": False,
    },
    "duress_pin": {
        "label": "Duress PIN at the lock screen",
        "how": "Typing the duress PIN shows the ordinary 'Incorrect PIN. Try again.' screen while the alert is armed silently, so a person watching sees a mistyped PIN.",
        "actions": 5,
        "silent": True,
        "fallback": False,
    },
    "safe_phrase": {
        "label": "Safe phrase (simulated on-device keyword spotting)",
        "how": "A pre-agreed phrase said in an ordinary sentence is matched on the device by a small keyword spotter (simulated here). Audio never leaves the phone.",
        "actions": 1,
        "silent": True,
        "fallback": False,
    },
    "accessibility_shortcut": {
        "label": "Accessibility shortcut (fallback)",
        "how": "For a user who cannot operate the touch screen openly: a held hardware key or the system voice-access shortcut arms the alert. Large hit target, no visuals required.",
        "actions": 1,
        "silent": True,
        "fallback": True,
    },
    "checkin_help": {
        "label": "Answer 'I need help' to a discreet check-in",
        "how": "When the contextual assessment suggests a check-in, answering 'I need help' starts the same armed flow. Answering 'I'm OK' simply closes the prompt.",
        "actions": 1,
        "silent": False,
        "fallback": False,
    },
}

DUPLICATE_ARM_WINDOW_S = 60.0


@dataclass
class ArmedAlert:
    incident_id: str
    method: str
    armed_at: float
    deadline: float
    grace_s: float
    state: str = "armed"  # armed | dispatched | cancelled
    dispatched_at: float | None = None
    cancelled_at: float | None = None
    cancel_reason: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["method_label"] = METHOD_INFO.get(self.method, {}).get("label", self.method)
        return d


class ActivationController:
    """State machine for armed → (dispatched | cancelled)."""

    def __init__(self, clock, grace_s: float = 15.0, cancel_pin: str = "7315", duress_pin: str = "1109"):
        self.clock = clock
        self.grace_s = float(grace_s)
        self.cancel_pin = str(cancel_pin)
        self.duress_pin = str(duress_pin)
        self.armed: ArmedAlert | None = None
        self.wrong_cancel_attempts = 0

    # ------------------------------------------------------------------ arm
    def arm(self, incident_id: str, method: str) -> ArmedAlert:
        if method not in METHOD_INFO:
            raise ValueError(f"unknown activation method: {method}")
        now = self.clock.now()
        if self.armed is not None and self.armed.state == "armed":
            # an impatient second gesture must not reset the countdown
            return self.armed
        self.armed = ArmedAlert(
            incident_id=incident_id,
            method=method,
            armed_at=now,
            deadline=now + self.grace_s,
            grace_s=self.grace_s,
            state="armed",
        )
        self.wrong_cancel_attempts = 0
        return self.armed

    def due(self) -> bool:
        a = self.armed
        return a is not None and a.state == "armed" and self.clock.now() >= a.deadline

    def remaining_s(self) -> float:
        a = self.armed
        if a is None or a.state != "armed":
            return 0.0
        return max(0.0, a.deadline - self.clock.now())

    def mark_dispatched(self) -> ArmedAlert:
        if self.armed is None or self.armed.state != "armed":
            raise RuntimeError("no armed alert to dispatch")
        self.armed.state = "dispatched"
        self.armed.dispatched_at = self.clock.now()
        return self.armed

    # --------------------------------------------------------------- cancel
    def cancel(self, pin: str) -> bool:
        """Cancel a false alarm with the user's cancel code.

        Works while armed (nothing has left the phone) and after dispatch
        (the engine then sends a cancellation notice).
        """
        if self.armed is None or self.armed.state == "cancelled":
            return False
        if str(pin) != self.cancel_pin:
            self.wrong_cancel_attempts += 1
            return False
        self.armed.state = "cancelled"
        self.armed.cancelled_at = self.clock.now()
        self.armed.cancel_reason = "user_cancelled_false_alarm"
        self.wrong_cancel_attempts = 0
        return True

    def clear(self) -> None:
        self.armed = None
        self.wrong_cancel_attempts = 0


def decoy_response(method: str) -> dict | None:
    """What a bystander sees when a duress method is used."""
    if method == "duress_pin":
        return {
            "screen": "lock_pin_error",
            "message": "Incorrect PIN. Try again.",
            "note": "The lock screen shows a normal mistyped-PIN error. The alert was armed silently.",
        }
    if method == "triple_tap":
        return {"screen": "screen_off", "message": "", "note": "The screen stays dark; only a silent armed state changes."}
    if method == "safe_phrase":
        return {"screen": "unchanged", "message": "", "note": "Nothing is shown; the phrase was matched on the device."}
    if method == "accessibility_shortcut":
        return {"screen": "unchanged", "message": "", "note": "No prompt is shown; the shortcut armed the alert."}
    return None
