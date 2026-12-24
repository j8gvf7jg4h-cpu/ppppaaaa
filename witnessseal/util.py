"""Small shared helpers: canonical JSON, hashing, encoding and time formatting."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64


def canonical(obj) -> bytes:
    """Deterministic JSON encoding used for every hash and signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def new_id(prefix: str, nbytes: int = 6) -> str:
    """Short, unguessable reference such as ``inc_3f9a2c1b7d0e``."""
    return f"{prefix}_{secrets.token_hex(nbytes)}"


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_local(ts: float) -> str:
    """Readable timestamp in the demonstration timezone (Asia/Seoul, UTC+9)."""
    from datetime import timedelta

    tz = timezone(timedelta(hours=9))
    return datetime.fromtimestamp(ts, tz=tz).strftime("%Y-%m-%d %H:%M:%S KST")


def short_hash(h: str, n: int = 12) -> str:
    return h[:n] if h else h


def mask_phone(number: str) -> str:
    """Mask a phone number for logs and exported summaries."""
    digits = "".join(ch for ch in number if ch.isdigit())
    if len(digits) < 4:
        return "***"
    return "***-****-" + digits[-4:]


def mask_email(address: str) -> str:
    if "@" not in address:
        return "***"
    name, domain = address.split("@", 1)
    keep = name[:1] if name else ""
    return f"{keep}***@{domain}"


def round_coarse(lat: float, lon: float, meters: int = 250) -> tuple[float, float]:
    """Round a coordinate to a grid of roughly ``meters`` metres per cell.

    Used wherever a location leaves the device.  The grid is deliberately
    coarse so that an exact home or workplace cannot be read from a shared
    alert.  At Seoul's latitude one degree of latitude is about 111.32 km and
    one degree of longitude is about 88.5 km; the smaller of the two is used
    for both axes so the true cell is never finer than ``meters``.
    """
    if meters <= 0:
        raise ValueError("meters must be positive")
    deg_lat = meters / 111_320.0
    deg_lon = meters / 88_500.0
    return (round(lat / deg_lat) * deg_lat, round(lon / deg_lon) * deg_lon)
