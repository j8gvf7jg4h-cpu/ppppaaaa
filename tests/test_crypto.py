import os

import pytest

from witnessseal.crypto import (
    CryptoError,
    aes_open,
    aes_seal,
    derive_master_key,
    generate_signing_key,
    key_fingerprint,
    private_key_bytes,
    public_key_bytes,
    sign,
    unwrap_key,
    verify_signature,
    wrap_key,
)


def test_kdf_is_deterministic():
    salt = b"0" * 16
    a = derive_master_key("passphrase", salt)
    b = derive_master_key("passphrase", salt)
    assert a == b and len(a) == 32


def test_kdf_changes_with_salt_and_passphrase():
    assert derive_master_key("a", b"1" * 16) != derive_master_key("a", b"2" * 16)
    assert derive_master_key("a", b"1" * 16) != derive_master_key("b", b"1" * 16)


def test_kdf_rejects_empty_passphrase():
    with pytest.raises(ValueError):
        derive_master_key("", b"0" * 16)


def test_aes_roundtrip_and_random_nonce():
    key = os.urandom(32)
    n1, c1 = aes_seal(key, b"hello", b"aad")
    n2, c2 = aes_seal(key, b"hello", b"aad")
    assert n1 != n2 and c1 != c2
    assert aes_open(key, n1, c1, b"aad") == b"hello"


def test_aes_rejects_modified_ciphertext():
    key = os.urandom(32)
    n, c = aes_seal(key, b"hello", b"aad")
    bad = bytearray(c)
    bad[0] ^= 1
    with pytest.raises(CryptoError):
        aes_open(key, n, bytes(bad), b"aad")


def test_aes_rejects_modified_aad_and_wrong_key():
    key = os.urandom(32)
    n, c = aes_seal(key, b"hello", b"aad")
    with pytest.raises(CryptoError):
        aes_open(key, n, c, b"other")
    with pytest.raises(CryptoError):
        aes_open(os.urandom(32), n, c, b"aad")


def test_wrap_unwrap_roundtrip_and_context_binding():
    kek = os.urandom(32)
    dek = os.urandom(32)
    box = wrap_key(kek, dek, "witnessseal-dek-v1")
    assert unwrap_key(kek, box) == dek
    box["context"] = "witnessseal-sign-v1"
    with pytest.raises(CryptoError):
        unwrap_key(kek, box)


def test_ed25519_sign_verify_and_reject():
    key = generate_signing_key()
    pub = key.public_key()
    sig = sign(key, b"message")
    assert verify_signature(pub, sig, b"message")
    assert not verify_signature(pub, sig, b"other message")
    other = generate_signing_key()
    assert not verify_signature(other.public_key(), sig, b"message")


def test_private_public_bytes_roundtrip():
    from witnessseal.crypto import load_private_key, load_public_key

    key = generate_signing_key()
    raw = private_key_bytes(key)
    pub_raw = public_key_bytes(key)
    loaded = load_private_key(raw)
    assert verify_signature(load_public_key(pub_raw), sign(loaded, b"x"), b"x")


def test_key_fingerprint_is_short_and_stable():
    pub = public_key_bytes(generate_signing_key())
    fp = key_fingerprint(pub)
    assert len(fp) == 16 and fp == key_fingerprint(pub)
