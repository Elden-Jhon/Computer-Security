"""Built-in self test:  SecureVoice --selftest   (or  python -m securevoice.selftest)

Runs Laptop 1 -> MITM -> Laptop 3 on this machine (localhost) with real sockets,
real keys and every attack mode, checks the audio library loads, and writes the
report to <data folder>/selftest.txt.  Exit code 0 = everything passed.
"""
from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path


def run() -> tuple[bool, list[str]]:
    from .audio import make_test_wav
    from .crypto_layers import generate_rsa_keypair
    from .mitm import MITM, Route
    from .node import Node

    lines, ok = [], True

    def check(name: str, passed: bool, detail: str = ""):
        nonlocal ok
        ok &= passed
        lines.append(f"[{'PASS' if passed else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    tmp = Path(tempfile.mkdtemp(prefix="securevoice_selftest_"))
    k1, k3 = generate_rsa_keypair(), generate_rsa_keypair()
    ev3, got3, got1 = [], [], []
    l1 = Node(k1, k3.public_key(), "127.0.0.1", 0, tmp / "in1", on_message=lambda p, d: got1.append(d),
              on_event=lambda e: None)
    l3 = Node(k3, k1.public_key(), "127.0.0.1", 0, tmp / "in3", on_message=lambda p, d: got3.append(d),
              on_event=ev3.append)
    l1.start(); l3.start()
    m = MITM([Route("L1->L3", 0, "127.0.0.1", l3.port), Route("L3->L1", 0, "127.0.0.1", l1.port)],
             bind_host="127.0.0.1", capture_dir=tmp / "captures", on_event=lambda e: None)
    m.start()

    def wait(pred, t=15.0):
        end = time.time() + t
        while time.time() < end and not pred():
            time.sleep(0.05)
        return pred()

    try:
        wav = make_test_wav(60)
        l1.send("127.0.0.1", m.routes[0].port, wav)
        check("60 s voice message L1 -> MITM -> L3", wait(lambda: got3 == [wav]))
        back = make_test_wav(5, freq=660)
        l3.send("127.0.0.1", m.routes[1].port, back)
        check("reply L3 -> MITM -> L1", wait(lambda: got1 == [back]))
        wait(lambda: len(m.sessions) >= 2)
        a = m.analyze() and m.last_analysis
        check("passive analysis: ciphertext looks random", bool(a and a.entropy > 7.99 and a.repeated_blocks == 0),
              f"entropy {a.entropy:.4f}" if a else "")
        for mode, word in (("tamper", "IntegrityError"), ("replay", "ReplayError"),
                           ("inject", "IntegrityError"), ("keyswap", "HandshakeError")):
            m.mode = mode
            before = len(ev3)
            l1.send("127.0.0.1", m.routes[0].port, make_test_wav(1))
            check(f"active attack '{mode}' blocked", wait(lambda: any(word in e for e in ev3[before:]), 8), word)
        m.mode = "pass"
        before = len(ev3)
        m.resend_last_session()
        check("session replay blocked", wait(lambda: any("HandshakeError" in e for e in ev3[before:]), 8))
        r = m.bruteforce(1.0) and m.last_bruteforce
        check("brute force fails", bool(r and r.found_key is None), f"{r.rate:,.0f} keys/s" if r else "")
    except Exception as exc:
        check("unexpected error", False, repr(exc))
    finally:
        m.stop(); l1.stop(); l3.stop()

    # ---- single-layer (AES-only) mode: delivers, but tampering is NOT detected
    try:
        from .node import AES_ONLY
        a1, a3 = generate_rsa_keypair(), generate_rsa_keypair()
        agot, aev = [], []
        ar = Node(a3, a1.public_key(), "127.0.0.1", 0, tmp / "ain3",
                  on_message=lambda p, d: agot.append(d), on_event=aev.append,
                  mode=AES_ONLY, passphrase="selftest-pass")
        at = Node(a1, a3.public_key(), "127.0.0.1", 0, tmp / "ain1", on_event=lambda e: None,
                  mode=AES_ONLY, passphrase="selftest-pass")
        ar.start(); at.start()
        am = MITM([Route("L1->L3", 0, "127.0.0.1", ar.port)], bind_host="127.0.0.1",
                  capture_dir=tmp / "acap", on_event=lambda e: None)
        am.start()
        wav = make_test_wav(2)
        at.send("127.0.0.1", am.routes[0].port, wav)
        check("AES-only mode delivers the message", wait(lambda: agot == [wav]))
        am.mode = "tamper"
        at.send("127.0.0.1", am.routes[0].port, make_test_wav(2))
        got_bad = wait(lambda: len(agot) == 2)
        check("AES-only: tampering is NOT detected (expected weakness)",
              got_bad and agot[1] != make_test_wav(2) and not any("REJECTED" in e for e in aev))
        am.stop(); ar.stop(); at.stop()
    except Exception as exc:
        check("AES-only mode", False, repr(exc))

    try:
        import sounddevice as sd
        devs = sd.query_devices()
        check("audio library loads", True, f"{len(devs)} audio device(s) found")
    except Exception as exc:
        check("audio library loads", False, str(exc))
    return ok, lines


def main() -> int:
    from .paths import data_dir
    ok, lines = run()
    report = "\n".join(["SecureVoice self test", *lines, "", "RESULT: " + ("ALL PASSED" if ok else "FAILED")])
    try:
        (data_dir() / "selftest.txt").write_text(report + "\n")
    except OSError:
        pass
    try:
        print(report, flush=True)
    except Exception:                      # windowed .exe has no console
        pass
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
