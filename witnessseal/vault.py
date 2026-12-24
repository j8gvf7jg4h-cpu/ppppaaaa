"""Tamper-evident, encrypted local evidence vault.

Every sealed record carries:

* a header bound into the ciphertext as AES-GCM associated data;
* an AES-256-GCM ciphertext (confidentiality + integrity of content);
* a SHA-256 record hash that includes the previous record's hash (a chain);
* an Ed25519 signature over the record hash;
* a sequence number.

On top of the chain, :meth:`EvidenceVault.anchor` writes a signed checkpoint
with the chain head and a Merkle root, so truncation, reordering and replay of
an older valid record are detected as well.  :meth:`EvidenceVault.merkle_proof`
produces an inclusion proof for one record that an auditor can check without
seeing any content.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

from .clock import Clock
from .crypto import (
    KDF_N,
    KDF_P,
    KDF_R,
    CryptoError,
    aes_open,
    aes_seal,
    derive_master_key,
    generate_signing_key,
    key_fingerprint,
    load_private_key,
    load_public_key,
    private_key_bytes,
    public_key_bytes,
    sign,
    verify_signature,
    wrap_key,
    unwrap_key,
)
from .util import GENESIS_HASH, b64d, b64e, canonical, sha256_hex, short_hash


def record_hash_of(header: dict, nonce: bytes, ciphertext: bytes) -> str:
    """Hash over the header, nonce and ciphertext — changes if any of them change."""
    aad = canonical(header)
    return sha256_hex(aad + b"|" + b64e(nonce).encode("ascii") + b"|" + sha256_hex(ciphertext).encode("ascii"))


def _leaf(record_hash_hex: str) -> str:
    return sha256_hex(b"\x00" + bytes.fromhex(record_hash_hex))


def _node(left_hex: str, right_hex: str) -> str:
    return sha256_hex(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def merkle_levels(hashes: list[str]) -> list[list[str]]:
    if not hashes:
        return [[]]
    level = [_leaf(h) for h in hashes]
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])  # promoted untouched
        level = nxt
        levels.append(level)
    return levels


def merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return GENESIS_HASH
    return merkle_levels(hashes)[-1][0]


def merkle_proof(hashes: list[str], index: int) -> list[dict]:
    levels = merkle_levels(hashes)
    path = []
    i = index
    for level in levels[:-1]:
        if i % 2 == 0:
            if i + 1 < len(level):
                path.append({"side": "right", "hash": level[i + 1]})
        else:
            path.append({"side": "left", "hash": level[i - 1]})
        i //= 2
    return path


def verify_merkle_proof(record_hash_hex: str, path: list[dict], root: str) -> bool:
    cur = _leaf(record_hash_hex)
    for step in path:
        if step["side"] == "right":
            cur = _node(cur, step["hash"])
        elif step["side"] == "left":
            cur = _node(step["hash"], cur)
        else:  # pragma: no cover
            return False
    return cur == root


class EvidenceVault:
    def __init__(self, clock: Clock, passphrase: str, kdf_n: int = KDF_N):
        self.clock = clock
        self.salt = os.urandom(16)
        self.kdf = {"n": kdf_n, "r": KDF_R, "p": KDF_P}
        self._master = derive_master_key(passphrase, self.salt, kdf_n, KDF_R, KDF_P)
        self._dek = os.urandom(32)
        signing_key = generate_signing_key()
        self._signing_key = signing_key
        self._priv_raw = private_key_bytes(signing_key)
        self._pub_raw = public_key_bytes(signing_key)
        self.public_key_hex = self._pub_raw.hex()
        self.key_fpr = key_fingerprint(self._pub_raw)
        # Wrapped separately under the master key: one key for confidentiality,
        # one for integrity.  Neither can do the other's job.
        self.wrapped_dek = wrap_key(self._master, self._dek, "witnessseal-dek-v1")
        self.wrapped_signing_key = wrap_key(self._master, self._priv_raw, "witnessseal-sign-v1")
        self.records: list[dict] = []
        self.anchors: list[dict] = []

    # ------------------------------------------------------------ properties
    @property
    def dek(self) -> bytes:
        return self._dek

    @property
    def master_key(self) -> bytes:
        return self._master

    def public_key(self):
        return load_public_key(self._pub_raw)

    # ---------------------------------------------------------------- record
    def add_record(self, incident_id: str, kind: str, content, meta: dict | None = None, created_at: float | None = None) -> dict:
        if isinstance(content, str):
            content = content.encode("utf-8")
        ts = self.clock.now() if created_at is None else float(created_at)
        seq = len(self.records) + 1
        prev = self.records[-1]["record_hash"] if self.records else GENESIS_HASH
        header = {
            "seq": seq,
            "incident_id": incident_id,
            "kind": kind,
            "created_at": round(ts, 3),
            "prev_hash": prev,
            "key_fpr": self.key_fpr,
            "meta": dict(meta or {}),
        }
        aad = canonical(header)
        nonce, ct = aes_seal(self._dek, content, aad)
        ct_hash = sha256_hex(ct)
        rh = record_hash_of(header, nonce, ct)
        sig = sign(self._signing_key, bytes.fromhex(rh))
        rec = {
            "header": header,
            "nonce": b64e(nonce),
            "ciphertext": b64e(ct),
            "ciphertext_sha256": ct_hash,
            "record_hash": rh,
            "signature": b64e(sig),
        }
        self.records.append(rec)
        return rec

    def read_record(self, seq: int) -> bytes:
        """Decrypt one record (owner only).  Raises CryptoError when altered."""
        rec = self.records[seq - 1]
        header = rec["header"]
        return aes_open(self._dek, b64d(rec["nonce"]), b64d(rec["ciphertext"]), canonical(header))

    def list_records(self, incident_id: str | None = None) -> list[dict]:
        out = []
        for rec in self.records:
            h = rec["header"]
            if incident_id is not None and h["incident_id"] != incident_id:
                continue
            out.append(
                {
                    "seq": h["seq"],
                    "incident_id": h["incident_id"],
                    "kind": h["kind"],
                    "created_at": h["created_at"],
                    "record_hash": rec["record_hash"],
                    "record_hash_short": short_hash(rec["record_hash"], 16),
                    "meta": h.get("meta", {}),
                }
            )
        return out

    # ---------------------------------------------------------------- anchor
    def anchor(self, label: str = "checkpoint") -> dict:
        """Sign the current chain head and Merkle root (defeats tail truncation)."""
        seq = len(self.records)
        head = self.records[-1]["record_hash"] if self.records else GENESIS_HASH
        root = merkle_root([r["record_hash"] for r in self.records])
        body = {
            "anchor_id": f"anc_{len(self.anchors) + 1:04d}",
            "seq": seq,
            "head_hash": head,
            "merkle_root": root,
            "created_at": round(self.clock.now(), 3),
            "label": label,
            "key_fpr": self.key_fpr,
        }
        sig = sign(self._signing_key, canonical(body))
        anc = dict(body)
        anc["signature"] = b64e(sig)
        self.anchors.append(anc)
        return anc

    def proof_for(self, seq: int) -> dict:
        hashes = [r["record_hash"] for r in self.records]
        path = merkle_proof(hashes, seq - 1)
        return {"seq": seq, "record_hash": hashes[seq - 1], "path": path, "root": merkle_root(hashes)}

    # ---------------------------------------------------------------- verify
    def verify(self, check_anchors: bool = True) -> dict:
        problems: list[dict] = []
        pub = self.public_key()
        prev = GENESIS_HASH
        for i, rec in enumerate(self.records):
            expect = i + 1
            h = rec.get("header", {})
            if h.get("seq") != expect:
                problems.append({"seq": expect, "code": "seq_mismatch", "detail": f"expected seq {expect}, found {h.get('seq')}"})
            if h.get("prev_hash") != prev:
                problems.append({"seq": expect, "code": "chain_break", "detail": "prev_hash does not match the previous record"})
            try:
                ct = b64d(rec["ciphertext"])
                nonce = b64d(rec["nonce"])
                sig = b64d(rec["signature"])
                rh = rec["record_hash"]
            except Exception:  # noqa: BLE001 - malformed record
                problems.append({"seq": expect, "code": "malformed_record", "detail": "record fields are missing or not decodable"})
                prev = rec.get("record_hash", prev)
                continue
            if rec.get("ciphertext_sha256") != sha256_hex(ct):
                problems.append({"seq": expect, "code": "payload_hash_mismatch", "detail": "ciphertext hash does not match the stored digest"})
            computed = record_hash_of(h, nonce, ct)
            if computed != rh:
                problems.append({"seq": expect, "code": "record_hash_mismatch", "detail": "header, nonce or ciphertext was changed"})
            if not verify_signature(pub, sig, bytes.fromhex(rh)):
                problems.append({"seq": expect, "code": "signature_invalid", "detail": "Ed25519 signature does not verify with the owner key"})
            prev = rh

        head = prev if self.records else GENESIS_HASH
        root = merkle_root([r["record_hash"] for r in self.records]) if self.records else GENESIS_HASH

        if check_anchors:
            for a in self.anchors:
                body = {k: v for k, v in a.items() if k != "signature"}
                try:
                    sig_ok = verify_signature(pub, b64d(a["signature"]), canonical(body))
                except Exception:  # noqa: BLE001
                    sig_ok = False
                if not sig_ok:
                    problems.append({"seq": a.get("seq"), "code": "anchor_signature_invalid", "detail": f"anchor {a.get('anchor_id')} signature failed"})
                    continue
                if len(self.records) < a["seq"]:
                    problems.append({"seq": a["seq"], "code": "ledger_truncated", "detail": f"anchor {a['anchor_id']} signed {a['seq']} records but only {len(self.records)} remain"})
                    continue
                rec_at = self.records[a["seq"] - 1]["record_hash"] if a["seq"] > 0 else GENESIS_HASH
                if rec_at != a["head_hash"]:
                    problems.append({"seq": a["seq"], "code": "anchor_head_mismatch", "detail": f"chain head at record {a['seq']} differs from anchor {a['anchor_id']}"})
                root_at = merkle_root([r["record_hash"] for r in self.records[: a["seq"]]]) if a["seq"] > 0 else GENESIS_HASH
                if root_at != a["merkle_root"]:
                    problems.append({"seq": a["seq"], "code": "anchor_merkle_mismatch", "detail": f"Merkle root differs from anchor {a['anchor_id']}"})

        return {
            "ok": len(problems) == 0,
            "n_records": len(self.records),
            "n_anchors": len(self.anchors),
            "head_hash": head,
            "merkle_root": root,
            "problems": problems[:60],
            "n_problems": len(problems),
            "checked_at": self.clock.now(),
        }

    # --------------------------------------------------------------- tamper
    def snapshot(self) -> dict:
        """A pristine copy for restoration after a tamper demonstration."""
        return copy.deepcopy({"records": self.records, "anchors": self.anchors})

    def restore(self, snap: dict) -> None:
        self.records = copy.deepcopy(snap["records"])
        self.anchors = copy.deepcopy(snap["anchors"])

    def tamper(self, mode: str, seq: int | None = None) -> str:
        """Apply one unauthorised change in place and describe it.

        The modes model an attacker who has file-level access to the vault
        but not the owner's keys.
        """
        n = len(self.records)
        if n == 0:
            raise ValueError("no records to tamper with")
        target = seq if seq is not None else max(1, n // 2)

        if mode == "ciphertext_bitflip":
            rec = self.records[target - 1]
            ct = bytearray(b64d(rec["ciphertext"]))
            ct[len(ct) // 2] ^= 0x01
            rec["ciphertext"] = b64e(bytes(ct))
            return f"Flipped one bit in the ciphertext of record {target}"
        if mode == "timestamp_edit":
            rec = self.records[target - 1]
            old = rec["header"]["created_at"]
            rec["header"]["created_at"] = round(old + 3600.0, 3)
            return f"Moved record {target} timestamp forward by one hour"
        if mode == "meta_edit":
            rec = self.records[target - 1]
            rec["header"]["meta"] = dict(rec["header"].get("meta", {}), edited="attacker")
            return f"Changed public metadata of record {target}"
        if mode == "signature_forge":
            rec = self.records[target - 1]
            rogue = generate_signing_key()
            rec["signature"] = b64e(sign(rogue, bytes.fromhex(rec["record_hash"])))
            return f"Re-signed record {target} with a different (rogue) key"
        if mode == "edit_and_rehash":
            rec = self.records[target - 1]
            rec["header"]["created_at"] = round(rec["header"]["created_at"] + 3600.0, 3)
            rec["record_hash"] = record_hash_of(rec["header"], b64d(rec["nonce"]), b64d(rec["ciphertext"]))
            return f"Edited record {target} timestamp and recomputed its hash without the signing key"
        if mode == "delete_record":
            removed = self.records.pop(target - 1)
            return f"Deleted record {removed['header']['seq']} from the middle of the ledger"
        if mode == "reorder_records":
            if n < 2:
                raise ValueError("need at least two records to reorder")
            self.records[-1], self.records[-2] = self.records[-2], self.records[-1]
            return "Swapped the last two records"
        if mode == "truncate_tail":
            k = min(2, max(1, n - 1))
            del self.records[-k:]
            return f"Removed the last {k} record(s) from the ledger tail"
        if mode == "replay_old_record":
            old = copy.deepcopy(self.records[0])
            self.records[-1] = old
            return "Replaced the last record with an old valid record (replay)"
        raise ValueError(f"unknown tamper mode: {mode}")

    # ------------------------------------------------------------ disk store
    def to_disk(self, directory: str | Path) -> Path:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        meta = {
            "format": "witnessseal-vault-v1",
            "salt": b64e(self.salt),
            "kdf": self.kdf,
            "wrapped_dek": self.wrapped_dek,
            "wrapped_signing_key": self.wrapped_signing_key,
            "public_key": self.public_key_hex,
            "key_fpr": self.key_fpr,
        }
        (directory / "vault_meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
        with (directory / "records.jsonl").open("w", encoding="utf-8") as fh:
            for rec in self.records:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        with (directory / "anchors.jsonl").open("w", encoding="utf-8") as fh:
            for a in self.anchors:
                fh.write(json.dumps(a, ensure_ascii=False) + "\n")
        return directory

    @classmethod
    def open_from_disk(cls, directory: str | Path, passphrase: str) -> "EvidenceVault":
        directory = Path(directory)
        meta = json.loads((directory / "vault_meta.json").read_text(encoding="utf-8"))
        vault = cls.__new__(cls)
        vault.clock = Clock()
        vault.salt = b64d(meta["salt"])
        vault.kdf = meta["kdf"]
        vault._master = derive_master_key(passphrase, vault.salt, vault.kdf["n"], vault.kdf["r"], vault.kdf["p"])
        vault.wrapped_dek = meta["wrapped_dek"]
        vault.wrapped_signing_key = meta["wrapped_signing_key"]
        vault._dek = unwrap_key(vault._master, vault.wrapped_dek)
        vault._priv_raw = unwrap_key(vault._master, vault.wrapped_signing_key)
        vault._signing_key = load_private_key(vault._priv_raw)
        vault.public_key_hex = meta["public_key"]
        vault._pub_raw = bytes.fromhex(vault.public_key_hex)
        vault.key_fpr = meta["key_fpr"]
        vault.records = [json.loads(line) for line in (directory / "records.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
        anc_path = directory / "anchors.jsonl"
        vault.anchors = [json.loads(line) for line in anc_path.read_text(encoding="utf-8").splitlines() if line.strip()] if anc_path.exists() else []
        return vault
