"""Unit tests for the cryptanalysis (passive attack) tools."""
import os

import pytest

from securevoice import cryptanalysis as ca
from securevoice.audio import make_test_wav
from securevoice.crypto_layers import SecureSender, SessionKeys


@pytest.fixture
def keys():
    return SessionKeys(os.urandom(32), os.urandom(32))


def test_entropy_of_random_is_close_to_8():
    assert ca.shannon_entropy(os.urandom(100_000)) > 7.99


def test_entropy_of_plain_audio_is_low():
    assert ca.shannon_entropy(make_test_wav(2)) < 7.5


def test_ciphertext_passes_chi_square_and_audio_fails(keys):
    wav = make_test_wav(5)
    ct = ca.parse_packet(SecureSender(keys).encrypt(wav)).ciphertext
    # A 5% test rejects truly random data 5% of the time, so the unit test uses a
    # very conservative bound (p ~ 1e-8); audio is ~10^5 times above it.
    assert ca.chi_square_uniform(ct) < 400
    assert ca.chi_square_uniform(wav) > 100 * ca.CHI2_CRITICAL_255_DF


def test_no_repeated_blocks_even_for_repetitive_plaintext(keys):
    plain = b"A" * 16 * 1000                 # ECB would give 999 repeats
    ct = ca.parse_packet(SecureSender(keys).encrypt(plain)).ciphertext
    assert ca.repeated_blocks(plain) == 999
    assert ca.repeated_blocks(ct) == 0


def test_size_leaks_duration(keys):
    ct = ca.parse_packet(SecureSender(keys).encrypt(make_test_wav(60))).ciphertext
    assert 59.5 < ca.estimated_duration(len(ct)) < 60.5


@pytest.mark.parametrize("bits", [4, 8, 12])
def test_reduced_keyspace_bruteforce_recovers_key(keys, bits):
    pkt = ca.parse_packet(SecureSender(keys).encrypt(make_test_wav(1)))
    r = ca.reduced_keyspace_bruteforce(pkt.iv, pkt.ciphertext, keys.enc_key, bits)
    assert r.found_key == keys.enc_key and r.tried <= 2 ** bits


def test_full_keyspace_bruteforce_is_infeasible(keys):
    pkt = ca.parse_packet(SecureSender(keys).encrypt(make_test_wav(1)))
    r = ca.bruteforce_aes256(pkt.iv, pkt.ciphertext, seconds=0.3)
    assert r.found_key is None and r.years_full_keyspace > 1e50
