"""Cryptographic building blocks for WitnessSeal.

Key separation is deliberate and is one of the privacy safeguards:

* the **master key** is derived from the owner's passphrase with scrypt and
  never encrypts evidence directly;
* a random **data encryption key (DEK)** protects evidence with AES-256-GCM;
* a random **Ed25519 signing key** signs the integrity chain and cannot
  decrypt anything;
* both the DEK and the signing key are wrapped separately under the master
  key, so a responder or auditor who is given a public key, hashes or a
  Merkle proof still cannot read any content.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .util import b64d, b64e, sha256_hex

KDF_N = 2 ** 14
KDF_R = 8
KDF_P = 1
KEY_BYTES = 32
NONCE_BYTES = 12


class CryptoError(Exception):
    """Raised when a key cannot be opened or a ciphertext fails authentication."""


def derive_master_key(passphrase: str, salt: bytes, n: int = KDF_N, r: int = KDF_R, p: int = KDF_P) -> bytes:
    """Derive a 256-bit master key from a passphrase with scrypt."""
    if not passphrase:
        raise ValueError("passphrase must not be empty")
    kdf = Scrypt(salt=salt, length=KEY_BYTES, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def aes_seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """AES-256-GCM encryption returning ``(nonce, ciphertext_with_tag)``."""
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ct


def aes_open(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM decryption; raises :class:`CryptoError` on any change."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:  # pragma: no cover - message only
        raise CryptoError("ciphertext or associated data failed authentication") from exc


def wrap_key(kek: bytes, key: bytes, context: str) -> dict:
    """Wrap ``key`` under ``kek`` with a context string bound as AAD."""
    nonce, ct = aes_seal(kek, key, context.encode("ascii"))
    return {"context": context, "nonce": b64e(nonce), "ciphertext": b64e(ct)}


def unwrap_key(kek: bytes, box: dict) -> bytes:
    return aes_open(kek, b64d(box["nonce"]), b64d(box["ciphertext"]), box["context"].encode("ascii"))


def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def load_private_key(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public_key(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)


def key_fingerprint(public_raw: bytes) -> str:
    """Short stable identifier for a signing public key."""
    return sha256_hex(public_raw)[:16]


def sign(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    return private_key.sign(data)


def verify_signature(public_key: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False
