"""Tests for the single-layer (AES-256-CBC only) mode and its weaknesses."""
import time

import pytest

from securevoice.audio import make_test_wav
from securevoice.crypto_layers import (AesOnlyReceiver, AesOnlySender,
                                       derive_key_from_passphrase, generate_rsa_keypair)
from securevoice.mitm import MITM, Route
from securevoice.node import AES_ONLY, FULL, Node

PASS = "seminar-demo-2026"


# ---- key derivation ----------------------------------------------------------
def test_pbkdf2_deterministic_per_salt():
    salt = b"\x01" * 16
    assert derive_key_from_passphrase(PASS, salt) == derive_key_from_passphrase(PASS, salt)
    assert len(derive_key_from_passphrase(PASS, salt)) == 32


def test_pbkdf2_changes_with_salt_and_passphrase():
    assert derive_key_from_passphrase(PASS, b"A" * 16) != derive_key_from_passphrase(PASS, b"B" * 16)
    assert derive_key_from_passphrase("other", b"A" * 16) != derive_key_from_passphrase(PASS, b"A" * 16)


def test_empty_passphrase_rejected():
    with pytest.raises(Exception):
        derive_key_from_passphrase("", b"A" * 16)


# ---- AES-only round trip and the missing integrity --------------------------
def test_aes_only_round_trip():
    key = derive_key_from_passphrase(PASS, b"S" * 16)
    wav = make_test_wav(2)
    packet = AesOnlySender(key).encrypt(wav)
    assert AesOnlyReceiver(key).decrypt(packet) == wav


def test_aes_only_tamper_is_not_detected():
    """A flipped bit in the ciphertext is NOT rejected (no HMAC) - the whole point."""
    key = derive_key_from_passphrase(PASS, b"S" * 16)
    packet = bytearray(AesOnlySender(key).encrypt(make_test_wav(2)))
    packet[16 + 32] ^= 0x01                      # flip a byte in an early ciphertext block
    out = AesOnlyReceiver(key).decrypt(bytes(packet))   # no exception
    assert out != make_test_wav(2)               # receiver accepted corrupted data


def test_aes_only_wrong_passphrase_gives_garbage_not_crash():
    wav = make_test_wav(2)
    packet = AesOnlySender(derive_key_from_passphrase(PASS, b"S" * 16)).encrypt(wav)
    out = AesOnlyReceiver(derive_key_from_passphrase("wrong", b"S" * 16)).decrypt(packet)
    assert out != wav


# ---- end to end through the MITM --------------------------------------------
def _lab(tmp_path, mode):
    k1, k3 = generate_rsa_keypair(), generate_rsa_keypair()
    got, ev = [], []
    rx = Node(k3, k1.public_key(), "127.0.0.1", 0, tmp_path / "in3",
              on_message=lambda p, d: got.append(d), on_event=ev.append, mode=mode, passphrase=PASS)
    tx = Node(k1, k3.public_key(), "127.0.0.1", 0, tmp_path / "in1", on_event=lambda e: None,
              mode=mode, passphrase=PASS)
    rx.start(); tx.start()
    m = MITM([Route("L1->L3", 0, "127.0.0.1", rx.port)], bind_host="127.0.0.1",
             capture_dir=tmp_path / "cap", on_event=lambda e: None)
    m.start()
    return rx, tx, m, got, ev


def _wait(pred, t=10.0):
    end = time.time() + t
    while time.time() < end and not pred():
        time.sleep(0.02)
    return pred()


def test_aes_only_delivers_through_relay(tmp_path):
    rx, tx, m, got, ev = _lab(tmp_path, AES_ONLY)
    try:
        wav = make_test_wav(2)
        tx.send("127.0.0.1", m.routes[0].port, wav)
        assert _wait(lambda: got == [wav])
        assert any("AES-only session" in e for e in ev)
    finally:
        m.stop(); rx.stop(); tx.stop()


def test_aes_only_tamper_slips_through_but_full_mode_blocks_it(tmp_path):
    rx, tx, m, got, ev = _lab(tmp_path, AES_ONLY)
    try:
        m.mode = "tamper"
        tx.send("127.0.0.1", m.routes[0].port, make_test_wav(2))
        assert _wait(lambda: len(got) == 1)          # delivered ...
        assert got[0] != make_test_wav(2)            # ... but corrupted
        assert not any("REJECTED" in e for e in ev)  # and NOT detected
    finally:
        m.stop(); rx.stop(); tx.stop()

    rx, tx, m, got, ev = _lab(tmp_path, FULL)
    try:
        m.mode = "tamper"
        tx.send("127.0.0.1", m.routes[0].port, make_test_wav(2))
        assert _wait(lambda: any("REJECTED" in e and "IntegrityError" in e for e in ev))
        assert got == []
    finally:
        m.stop(); rx.stop(); tx.stop()
