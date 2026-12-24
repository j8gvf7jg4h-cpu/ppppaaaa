"""Access control, unlock lockout and a tamper-evident access log.

Three roles exist, each with the smallest set of actions it needs:

* **owner** — the user: can read evidence, share, export, manage recipients,
  choose retention and shred;
* **responder** — an authorised recipient: can see only the shared alert
  summary and acknowledge it; never reads evidence;
* **auditor** — an independent reviewer: can verify the chain and Merkle
  proofs from public data; never reads content.
"""

from __future__ import annotations

from .util import GENESIS_HASH, canonical, iso_local, sha256_hex, short_hash

ROLES = {
    "owner": {
        "read_evidence",
        "seal_evidence",
        "share_alert",
        "manage_recipients",
        "export_report",
        "verify_integrity",
        "shred",
        "manage_retention",
        "view_shared_summary",
        "view_manifest",
        "check_merkle_proof",
        "acknowledge_alert",
    },
    "responder": {"view_shared_summary", "acknowledge_alert"},
    "auditor": {"verify_integrity", "view_manifest", "check_merkle_proof"},
}


class AccessDenied(PermissionError):
    pass


class LockedOut(PermissionError):
    pass


class AccessController:
    def __init__(self, clock, max_attempts: int = 5, lock_seconds: float = 300.0):
        self.clock = clock
        self.max_attempts = int(max_attempts)
        self.lock_seconds = float(lock_seconds)
        self.failed_attempts = 0
        self.locked_until = 0.0
        self.locked_events = 0
        self.log: list[dict] = []
        self._head = GENESIS_HASH

    # ----------------------------------------------------------- permissions
    def allowed(self, role: str, action: str) -> bool:
        return action in ROLES.get(role, set())

    def check(self, role: str, action: str) -> None:
        ok = self.allowed(role, action)
        self._append(actor=role, action=action, allowed=ok, detail="")
        if not ok:
            raise AccessDenied(f"role '{role}' may not perform '{action}'")

    # ------------------------------------------------------------ owner lock
    def is_locked(self) -> bool:
        return self.clock.now() < self.locked_until

    def lock_remaining_s(self) -> float:
        return max(0.0, self.locked_until - self.clock.now())

    def record_unlock_success(self) -> None:
        self.failed_attempts = 0
        self._append(actor="owner", action="unlock", allowed=True, detail="passphrase accepted")

    def record_unlock_failure(self) -> None:
        self.failed_attempts += 1
        locked = False
        if self.failed_attempts >= self.max_attempts:
            self.locked_until = self.clock.now() + self.lock_seconds
            self.failed_attempts = 0
            self.locked_events += 1
            locked = True
        self._append(actor="owner", action="unlock", allowed=False, detail="passphrase rejected" + (" — temporary lockout started" if locked else ""))

    # -------------------------------------------------------------- log chain
    def _append(self, actor: str, action: str, allowed: bool, detail: str) -> dict:
        n = len(self.log) + 1
        entry = {
            "n": n,
            "ts": round(self.clock.now(), 3),
            "actor": actor,
            "action": action,
            "allowed": bool(allowed),
            "detail": detail,
            "prev": self._head,
        }
        entry["entry_hash"] = sha256_hex(canonical(entry))
        self._head = entry["entry_hash"]
        self.log.append(entry)
        return entry

    def verify_log(self) -> dict:
        prev = GENESIS_HASH
        problems = []
        for i, e in enumerate(self.log):
            body = {k: v for k, v in e.items() if k != "entry_hash"}
            if e.get("prev") != prev:
                problems.append({"n": i + 1, "code": "log_chain_break"})
            if sha256_hex(canonical(body)) != e.get("entry_hash"):
                problems.append({"n": i + 1, "code": "log_entry_changed"})
            prev = e.get("entry_hash", prev)
        return {"ok": not problems, "entries": len(self.log), "problems": problems}

    def recent(self, n: int = 12) -> list[dict]:
        out = []
        for e in self.log[-n:]:
            out.append(
                {
                    "n": e["n"],
                    "time": iso_local(e["ts"]),
                    "actor": e["actor"],
                    "action": e["action"],
                    "allowed": e["allowed"],
                    "detail": e["detail"],
                    "hash": short_hash(e["entry_hash"], 12),
                }
            )
        return out
