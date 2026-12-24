"""Explicitly authorised recipients and minimum-necessary disclosure.

Each recipient is a fictional contact the user added on purpose, with a
consent reference and a per-recipient disclosure scope.  The payload builder
only ever includes the fields a recipient's scope allows; everything else
(exact track, address, audio, evidence content, anyone's identity) stays on
the device.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .util import canonical, round_coarse, sha256_hex

ALLOWED_SCOPES = {"alert", "coarse_location", "time"}

NEVER_SHARED = [
    "exact location track or home address",
    "staged evidence content (audio stub, notes, sensor snapshots)",
    "evidence encryption keys or vault files",
    "names or identities of any other person",
    "the user's contact list or phone number",
    "any claim that an offence was committed",
]


@dataclass(frozen=True)
class Recipient:
    id: str
    name: str
    relationship: str
    channel: str
    scopes: frozenset
    location_precision_m: int = 250
    consent_ref: str = ""
    verified: bool = True
    active: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "relationship": self.relationship,
            "channel": self.channel,
            "scopes": sorted(self.scopes),
            "location_precision_m": self.location_precision_m,
            "consent_ref": self.consent_ref,
            "verified": self.verified,
            "active": self.active,
        }


def default_recipients() -> list[Recipient]:
    """Fictional demo contacts.  None of them is a real person."""
    return [
        Recipient(
            id="rcp_flatmate",
            name="Contact A — flatmate (fictional)",
            relationship="flatmate",
            channel="push (simulated)",
            scopes=frozenset({"alert", "coarse_location", "time"}),
            location_precision_m=500,
            consent_ref="consent_A_2026-12-24",
        ),
        Recipient(
            id="rcp_sister",
            name="Contact B — sister (fictional)",
            relationship="family",
            channel="SMS (simulated)",
            scopes=frozenset({"alert", "coarse_location", "time"}),
            location_precision_m=250,
            consent_ref="consent_B_2026-12-24",
        ),
        Recipient(
            id="rcp_campus",
            name="Contact C — campus on-call desk (fictional)",
            relationship="campus security desk",
            channel="desk app (simulated)",
            scopes=frozenset({"alert", "time"}),
            location_precision_m=0,
            consent_ref="consent_C_2026-12-24",
        ),
        Recipient(
            id="rcp_neighbour",
            name="Contact D — neighbour (fictional)",
            relationship="neighbour",
            channel="push (simulated)",
            scopes=frozenset({"alert", "coarse_location"}),
            location_precision_m=1000,
            consent_ref="consent_D_2026-12-24",
        ),
    ]


def short_ref(incident_id: str) -> str:
    """A short public reference that does not reveal the internal identifier."""
    return "WS-" + sha256_hex(incident_id.encode("utf-8")).upper()[:6]


def check_recipient(recipient: Recipient) -> None:
    if not recipient.active:
        raise PermissionError(f"recipient {recipient.id} is not active")
    if not recipient.verified:
        raise PermissionError(f"recipient {recipient.id} has not confirmed consent")
    if not recipient.scopes:
        raise PermissionError(f"recipient {recipient.id} has no disclosure scope")
    if not set(recipient.scopes) <= ALLOWED_SCOPES:
        raise PermissionError(f"recipient {recipient.id} has an unknown scope")


def build_payload(recipient: Recipient, incident_id: str, created_at: float, exact_location: dict | None, iso_time: str) -> dict:
    """Build the smallest payload that still lets this recipient act.

    ``exact_location`` is ``{"lat": float, "lon": float}`` or ``None``.  It is
    coarsened here and the exact value is never copied into the payload.
    """
    check_recipient(recipient)
    fields = ["alert", "incident_ref"]
    payload: dict = {
        "type": "witnessseal.possible_distress_alert",
        "incident_ref": short_ref(incident_id),
        "message": (
            "Possible distress signal from a WitnessSeal user who asked for help. "
            "Please check on them. This is a request to check in, not a confirmed emergency."
        ),
        "requested_action": "Try to reach the person and check that they are safe.",
    }
    if "time" in recipient.scopes:
        payload["disclosed_at"] = iso_time
        fields.append("time")
    if "coarse_location" in recipient.scopes and exact_location is not None:
        lat, lon = round_coarse(exact_location["lat"], exact_location["lon"], recipient.location_precision_m)
        payload["coarse_location"] = {
            "lat": round(lat, 5),
            "lon": round(lon, 5),
            "precision_m": recipient.location_precision_m,
            "note": "rounded to a grid; the exact position is not shared",
        }
        fields.append("coarse_location")
    payload["disclosure_fields"] = sorted(fields)
    payload["privacy_notice"] = "You receive this because you are on the user's authorised list. Please do not forward."
    return payload


def payload_hash(payload: dict) -> str:
    return sha256_hex(canonical(payload))


def preview_all(recipients: list[Recipient], incident_id: str, created_at: float, exact_location: dict | None, iso_time: str) -> list[dict]:
    """What every authorised recipient would receive (for the transparency screen)."""
    out = []
    for r in recipients:
        if not r.active or not r.verified:
            out.append({"recipient_id": r.id, "name": r.name, "skipped": True, "reason": "inactive or consent not verified"})
            continue
        p = build_payload(r, incident_id, created_at, exact_location, iso_time)
        out.append({"recipient_id": r.id, "name": r.name, "payload": p, "payload_sha256": payload_hash(p)[:16]})
    return out


def find_unauthorised(recipients: list[Recipient], recipient_id: str) -> bool:
    """True when a recipient id is not on the user's authorised list."""
    return all(r.id != recipient_id for r in recipients)
