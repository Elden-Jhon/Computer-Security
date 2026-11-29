"""Integration tests: 3 nodes (source -> MITM -> destination) on localhost.

This is the same topology as the final 3-laptop test, with every attack mode.
"""
import time

import pytest

from securevoice.audio import make_test_wav
from securevoice.crypto_layers import generate_rsa_keypair
from securevoice.mitm import MITM, Route
from securevoice.node import Node


def wait_for(pred, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture(scope="module")
def keys():
    return {"l1": generate_rsa_keypair(), "l3": generate_rsa_keypair()}


class Lab:
    """Laptop 1 and Laptop 3 talk only through the MITM (both directions)."""
    def __init__(self, keys, tmp):
        self.ev1, self.ev3, self.got1, self.got3, self.mitm_log = [], [], [], [], []
        self.l1 = Node(keys["l1"], keys["l3"].public_key(), "127.0.0.1", 0, tmp / "in1",
                       on_message=lambda p, d: self.got1.append(d), on_event=self.ev1.append)
        self.l3 = Node(keys["l3"], keys["l1"].public_key(), "127.0.0.1", 0, tmp / "in3",
                       on_message=lambda p, d: self.got3.append(d), on_event=self.ev3.append)
        self.l1.start(); self.l3.start()
        self.mitm = MITM([Route("L1->L3", 0, "127.0.0.1", self.l3.port),
                          Route("L3->L1", 0, "127.0.0.1", self.l1.port)],
                         bind_host="127.0.0.1", capture_dir=tmp / "captures",
                         on_event=self.mitm_log.append)
        self.mitm.start()

    def l1_sends(self, data):          # Laptop 1 only knows the MITM's address
        self.l1.send("127.0.0.1", self.mitm.routes[0].port, data)

    def l3_sends(self, data):
        self.l3.send("127.0.0.1", self.mitm.routes[1].port, data)

    def rejected3(self, word):
        return wait_for(lambda: any("REJECTED" in e and word in e for e in self.ev3))

    def stop(self):
        self.mitm.stop(); self.l1.stop(); self.l3.stop()


@pytest.fixture
def lab(keys, tmp_path):
    lab = Lab(keys, tmp_path)
    yield lab
    lab.stop()


# ---- relay works both ways (user acceptance topology) --------------------
def test_pass_mode_both_directions(lab):
    a, b = make_test_wav(2), make_test_wav(2, freq=660)
    lab.l1_sends(a)
    assert wait_for(lambda: lab.got3 == [a])
    lab.l3_sends(b)
    assert wait_for(lambda: lab.got1 == [b])


def test_one_minute_message_through_mitm(lab):
    wav = make_test_wav(60)
    lab.l1_sends(wav)
    assert wait_for(lambda: lab.got3 == [wav], timeout=30)
    assert wait_for(lambda: lab.mitm.sessions and lab.mitm.sessions[-1].path)
    assert (lab.mitm.sessions[-1].path / "session.json").exists()


# ---- passive attack ---------------------------------------------------------
def test_passive_analysis_sees_only_random_bytes(lab):
    lab.l1_sends(make_test_wav(10))
    assert wait_for(lambda: lab.got3 and lab.mitm.sessions)
    report = "\n".join(lab.mitm.analyze())
    entropy = float(report.split("Shannon entropy          : ")[1].split()[0])
    assert entropy > 7.99
    assert "repeated 16-byte blocks  : 0" in report
    assert (lab.mitm.sessions[-1].path / "ciphertext_as_audio.wav").exists()


def test_bruteforce_fails_in_practice(lab):
    lab.l1_sends(make_test_wav(1))
    assert wait_for(lambda: lab.got3 and lab.mitm.sessions)
    lines = lab.mitm.bruteforce(seconds=0.5)
    assert "key found: no" in lines[1]


# ---- active attacks -----------------------------------------------------------
def test_tamper_detected(lab):
    lab.mitm.mode = "tamper"
    lab.l1_sends(make_test_wav(2))
    assert lab.rejected3("IntegrityError")
    assert lab.got3 == []


def test_replay_detected_and_original_still_delivered(lab):
    lab.mitm.mode = "replay"
    wav = make_test_wav(2)
    lab.l1_sends(wav)
    assert lab.rejected3("ReplayError")
    assert lab.got3 == [wav]                       # exactly one copy accepted


def test_injected_packet_rejected(lab):
    lab.mitm.mode = "inject"
    wav = make_test_wav(2)
    lab.l1_sends(wav)
    assert lab.rejected3("IntegrityError")
    assert lab.got3 == [wav]


def test_key_substitution_rejected(lab):
    lab.mitm.mode = "keyswap"
    lab.l1_sends(make_test_wav(2))
    assert lab.rejected3("HandshakeError")
    assert lab.got3 == []


def test_session_replay_on_new_connection_rejected(lab):
    wav = make_test_wav(2)
    lab.l1_sends(wav)
    assert wait_for(lambda: lab.got3 == [wav] and lab.mitm.sessions)
    lab.mitm.resend_last_session()
    assert lab.rejected3("HandshakeError")
    assert lab.got3 == [wav]


def test_reverse_direction_also_protected(lab):
    lab.mitm.mode = "tamper"
    lab.l3_sends(make_test_wav(2))
    assert wait_for(lambda: any("REJECTED" in e for e in lab.ev1))
    assert lab.got1 == []


def test_drop_is_a_denial_of_service_not_a_breach(lab):
    lab.mitm.mode = "drop"
    lab.l1_sends(make_test_wav(2))
    time.sleep(0.5)
    assert lab.got3 == []                          # message lost (DoS) ...
    assert not any("received" in e for e in lab.ev3)   # ... but nothing forged accepted


# ---- auto IP discovery helpers ----------------------------------------------
def test_auto_target_forwards_to_the_other_peer():
    from securevoice.mitm import build_routes
    m = MITM(build_routes("10.0.0.2", "10.0.0.3"), auto_peers=["10.0.0.2", "10.0.0.3"],
             bind_host="127.0.0.1")
    assert m._target_for("10.0.0.2") == "10.0.0.3"
    assert m._target_for("10.0.0.3") == "10.0.0.2"
    assert MITM(build_routes("a", "b"), bind_host="127.0.0.1")._target_for("10.0.0.2") is None


def test_discover_lan_peers_runs_without_error():
    from securevoice.mitm import discover_lan_peers
    peers, info = discover_lan_peers()
    assert isinstance(peers, list) and isinstance(info, dict)
    assert "own" in info and "gateway" in info
