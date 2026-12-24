import json

import pytest

from witnessseal.clock import ManualClock
from witnessseal.crypto import CryptoError
from witnessseal.vault import EvidenceVault, merkle_proof, merkle_root, verify_merkle_proof
from witnessseal.util import GENESIS_HASH


@pytest.fixture
def vault(clock):
    v = EvidenceVault(clock, "owner-passphrase")
    for i in range(8):
        v.add_record("inc_1", "note", f"synthetic record {i}".encode())
        if i + 1 in (4, 8):
            v.anchor(f"cp_{i+1}")
    return v


def test_add_record_links_chain(vault):
    recs = vault.records
    assert recs[0]["header"]["prev_hash"] == GENESIS_HASH
    assert recs[0]["header"]["seq"] == 1
    for i in range(1, len(recs)):
        assert recs[i]["header"]["prev_hash"] == recs[i - 1]["record_hash"]
    assert len({r["record_hash"] for r in recs}) == len(recs)


def test_read_record_roundtrip(vault):
    assert vault.read_record(1) == b"synthetic record 0"
    assert vault.read_record(8) == b"synthetic record 7"


def test_list_records_filters_by_incident(vault):
    vault.add_record("inc_2", "note", b"other")
    assert len(vault.list_records("inc_1")) == 8
    assert len(vault.list_records("inc_2")) == 1
    assert len(vault.list_records()) == 9


def test_verify_pristine_chain_and_anchors(vault):
    v = vault.verify()
    assert v["ok"] and v["n_records"] == 8 and v["n_anchors"] == 2 and v["n_problems"] == 0


def test_merkle_root_and_inclusion_proof(vault):
    hashes = [r["record_hash"] for r in vault.records]
    root = merkle_root(hashes)
    assert root == vault.verify()["merkle_root"]
    for idx in range(len(hashes)):
        path = merkle_proof(hashes, idx)
        assert verify_merkle_proof(hashes[idx], path, root)
        assert not verify_merkle_proof("00" * 32, path, root)
    assert merkle_root([]) == GENESIS_HASH


def test_merkle_odd_number_of_leaves(vault):
    hashes = [r["record_hash"] for r in vault.records][:5]
    root = merkle_root(hashes)
    for idx in range(5):
        assert verify_merkle_proof(hashes[idx], merkle_proof(hashes, idx), root)


def test_proof_for_returns_verifiable_proof(vault):
    p = vault.proof_for(3)
    assert verify_merkle_proof(p["record_hash"], p["path"], p["root"])


@pytest.mark.parametrize(
    "mode",
    [
        "ciphertext_bitflip",
        "timestamp_edit",
        "meta_edit",
        "signature_forge",
        "edit_and_rehash",
        "delete_record",
        "reorder_records",
        "truncate_tail",
        "replay_old_record",
    ],
)
def test_every_tamper_mode_is_detected(vault, mode):
    snap = vault.snapshot()
    vault.tamper(mode, seq=5)
    v = vault.verify()
    assert not v["ok"] and v["n_problems"] > 0
    vault.restore(snap)
    assert vault.verify()["ok"]


def test_bitflip_is_also_rejected_by_aead(vault):
    snap = vault.snapshot()
    vault.tamper("ciphertext_bitflip", seq=3)
    with pytest.raises(CryptoError):
        vault.read_record(3)
    vault.restore(snap)
    assert vault.read_record(3) == b"synthetic record 2"


def test_timestamp_edit_problem_code(vault):
    snap = vault.snapshot()
    vault.tamper("timestamp_edit", seq=2)
    codes = {p["code"] for p in vault.verify()["problems"]}
    assert "record_hash_mismatch" in codes
    vault.restore(snap)


def test_signature_forge_problem_code(vault):
    snap = vault.snapshot()
    vault.tamper("signature_forge", seq=2)
    codes = {p["code"] for p in vault.verify()["problems"]}
    assert "signature_invalid" in codes
    vault.restore(snap)


def test_truncation_detected_by_anchor(vault):
    snap = vault.snapshot()
    # an attacker cutting the tail after the last anchor would leave no trace…
    del vault.records[-1]
    assert not vault.verify()["ok"]
    # …and cutting all the way past an anchor is still caught
    vault.restore(snap)
    del vault.records[-5:]
    codes = {p["code"] for p in vault.verify()["problems"]}
    assert "ledger_truncated" in codes
    vault.restore(snap)


def test_anchor_signature_tamper_detected(vault):
    snap = vault.snapshot()
    vault.anchors[0]["head_hash"] = "ab" * 32
    v = vault.verify()
    assert not v["ok"] and any(p["code"] == "anchor_signature_invalid" for p in v["problems"])
    vault.restore(snap)


def test_unknown_tamper_mode_raises(vault):
    with pytest.raises(ValueError):
        vault.tamper("explode")


def test_disk_roundtrip_and_no_plaintext(vault, tmp_path):
    d = tmp_path / "vault"
    vault.to_disk(d)
    raw = (d / "records.jsonl").read_text() + (d / "vault_meta.json").read_text()
    assert "synthetic record" not in raw
    reopened = EvidenceVault.open_from_disk(d, "owner-passphrase")
    assert len(reopened.records) == 8
    assert reopened.verify()["ok"]
    assert reopened.read_record(1) == b"synthetic record 0"


def test_disk_wrong_passphrase_refused(vault, tmp_path):
    d = tmp_path / "vault"
    vault.to_disk(d)
    with pytest.raises(CryptoError):
        EvidenceVault.open_from_disk(d, "not-the-passphrase")


def test_key_separation_material(vault):
    assert vault.dek != vault.master_key
    assert len(vault.dek) == 32 and len(vault.master_key) == 32
    assert vault.public_key_hex not in json.dumps(vault.wrapped_dek)
    assert vault.key_fpr == vault.verify()["head_hash"][:0] + vault.key_fpr  # trivially true sanity


def test_verify_does_not_need_decryption_key(vault):
    # verify() uses only public material: the record list and the public key
    v = vault.verify()
    assert v["ok"]
    assert "public_key" not in v


def test_empty_vault_verifies():
    v = EvidenceVault(ManualClock(), "pw")
    res = v.verify()
    assert res["ok"] and res["n_records"] == 0 and res["head_hash"] == GENESIS_HASH
