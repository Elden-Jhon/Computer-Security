"""Reproducible experiments for the paper and slides.

    python docs/experiments.py

Writes docs/results.json and the charts in docs/figures/.
The "voice" input is a synthetic speech-like signal (harmonics + syllable-rate
amplitude envelope + noise) so the experiment runs without a microphone.
Replace it with a real recording via --wav my_voice.wav.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from securevoice import cryptanalysis as ca                      # noqa: E402
from securevoice.audio import pcm_to_wav                         # noqa: E402
from securevoice.crypto_layers import (SecureReceiver, SecureSender,   # noqa: E402
                                       accept_handshake, create_handshake,
                                       generate_rsa_keypair)

OUT = Path(__file__).parent
FIG = OUT / "figures"
BLUE, ORANGE = "#2a78d6", "#eb6834"
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"


def speech_like(seconds: float, rate: int = 16000, seed: int = 7) -> bytes:
    rng = np.random.default_rng(seed)
    t = np.arange(int(seconds * rate)) / rate
    f0 = 140 + 25 * np.sin(2 * np.pi * 0.7 * t)                  # drifting pitch
    phase = 2 * np.pi * np.cumsum(f0) / rate
    voiced = sum(np.sin(k * phase) / k for k in range(1, 9))
    envelope = np.clip(np.sin(2 * np.pi * 4 * t), 0, None) ** 1.5  # ~4 syllables/s
    pauses = (np.sin(2 * np.pi * 0.25 * t) > -0.6).astype(float)
    signal = 0.35 * voiced * envelope * pauses + 0.01 * rng.standard_normal(t.size)
    return pcm_to_wav((np.clip(signal, -1, 1) * 32000).astype("<i2").tobytes(), rate)


def _flip(packet: bytes, pos: int) -> bytes:
    b = bytearray(packet)
    b[pos] ^= 1
    return bytes(b)


def style(ax, title, xlabel, ylabel):
    ax.set_title(title, fontsize=10, color=INK, loc="left", pad=8)
    ax.set_xlabel(xlabel, fontsize=8, color=MUTED)
    ax.set_ylabel(ylabel, fontsize=8, color=MUTED)
    ax.tick_params(labelsize=7, colors=MUTED, length=0)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wav", help="use a real recording instead of the synthetic voice")
    args = ap.parse_args()
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    FIG.mkdir(parents=True, exist_ok=True)

    wav = Path(args.wav).read_bytes() if args.wav else speech_like(60)
    l1, l3 = generate_rsa_keypair(), generate_rsa_keypair()
    res: dict = {"input": args.wav or "synthetic speech-like signal, 60 s, 16 kHz mono 16-bit"}

    # ---- timing of each layer -------------------------------------------------
    t0 = time.perf_counter()
    keys, _ = create_handshake(l1, l3.public_key(), os.urandom(16))
    t1 = time.perf_counter()
    rx_keys = keys
    sender, receiver = SecureSender(keys), SecureReceiver(rx_keys)
    enc_t, dec_t = [], []
    for _ in range(5):
        a = time.perf_counter(); pkt = sender.encrypt(wav); b = time.perf_counter()
        r = SecureReceiver(rx_keys); r.decrypt(pkt); c = time.perf_counter()
        enc_t.append(b - a); dec_t.append(c - b)
    challenge = os.urandom(16)
    _, hs = create_handshake(l1, l3.public_key(), challenge)
    a = time.perf_counter(); accept_handshake(hs, l3, l1.public_key(), challenge); b = time.perf_counter()
    res["timing_ms"] = {
        "rsa_handshake_create": round((t1 - t0) * 1000, 2),
        "rsa_handshake_verify_unwrap": round((b - a) * 1000, 2),
        "aes_hmac_encrypt_60s": round(min(enc_t) * 1000, 2),
        "hmac_verify_aes_decrypt_60s": round(min(dec_t) * 1000, 2),
    }
    res["sizes"] = {"plaintext_bytes": len(wav), "packet_bytes": len(pkt),
                    "overhead_bytes": len(pkt) - len(wav), "handshake_bytes": len(hs)}

    # ---- statistical / pattern attack -------------------------------------------
    ct = ca.parse_packet(pkt).ciphertext
    pcm = wav[44:]
    res["statistics"] = {
        name: {"entropy_bits_per_byte": round(ca.shannon_entropy(d), 4),
               "chi_square": round(ca.chi_square_uniform(d), 1),
               "serial_correlation": round(ca.serial_correlation(d), 4),
               "repeated_16B_blocks": ca.repeated_blocks(d)}
        for name, d in (("plaintext_audio", pcm), ("ciphertext", ct))}
    res["statistics"]["chi_square_critical_255df_alpha_0.05"] = ca.CHI2_CRITICAL_255_DF
    same = [ca.parse_packet(sender.encrypt(wav)).ciphertext[:16] for _ in range(3)]
    res["same_plaintext_three_times_distinct_first_blocks"] = len(set(same)) == 3

    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.6), dpi=200, sharey=False)
    for ax, (title, data, color) in zip(axes, (("Plaintext voice (PCM)", pcm, ORANGE),
                                               ("Ciphertext seen by the MITM", ct, BLUE))):
        ax.bar(range(256), ca.byte_histogram(data), width=1.0, color=color, linewidth=0)
        style(ax, f"{title}\nentropy {ca.shannon_entropy(data):.3f} bits/byte",
              "byte value", "count")
        ax.set_xlim(-1, 256)
    fig.tight_layout()
    fig.savefig(FIG / "byte_histograms.png")
    plt.close(fig)

    # ---- brute force: measured on reduced key spaces -------------------------------
    from securevoice.crypto_layers import SessionKeys
    bf = []
    for bits in (8, 10, 12, 14, 16, 18, 20):
        runs = []
        for _ in range(6):                      # average over fresh random keys
            k = SessionKeys(os.urandom(32), os.urandom(32))
            p = ca.parse_packet(SecureSender(k).encrypt(wav[:4096]))
            r = ca.reduced_keyspace_bruteforce(p.iv, p.ciphertext, k.enc_key, bits)
            assert r.found_key == k.enc_key
            runs.append(r)
        bf.append({"unknown_bits": bits, "runs": len(runs),
                   "mean_tries": round(sum(r.tried for r in runs) / len(runs)),
                   "mean_seconds": round(sum(r.seconds for r in runs) / len(runs), 4),
                   "found": True})
    pk = ca.parse_packet(sender.encrypt(wav))
    full = ca.bruteforce_aes256(pk.iv, pk.ciphertext, seconds=5)
    rate = full.rate
    res["bruteforce"] = {"reduced_keyspace": bf, "keys_per_second": round(rate),
                         "full_256_found": full.found_key is not None,
                         "years_avg_2^128": 2 ** 127 / rate / 31_557_600,
                         "years_avg_2^256": full.years_full_keyspace}

    fig, ax = plt.subplots(figsize=(7.2, 2.8), dpi=200)
    xs = [b["unknown_bits"] for b in bf]
    ys = [max(b["mean_seconds"], 1e-4) for b in bf]
    ax.plot(xs, ys, color=BLUE, linewidth=2, marker="o", markersize=5, label="measured (mean of 6 keys)")
    ext = list(range(20, 41, 2))
    ax.plot(ext, [2 ** (x - 1) / rate for x in ext], color=BLUE, linewidth=2, linestyle=(0, (3, 3)),
            label="extrapolated (avg. case)")
    ax.set_yscale("log")
    style(ax, "Brute-force time grows 2x per unknown key bit", "unknown key bits", "seconds (log scale)")
    ax.annotate(f"256 bits ≈ {full.years_full_keyspace:.1e} years", xy=(40, 2 ** 39 / rate),
                xytext=(26, 2 ** 39 / rate), fontsize=7, color=MUTED, va="center")
    ax.legend(frameon=False, fontsize=7, loc="upper left")
    fig.tight_layout()
    fig.savefig(FIG / "bruteforce.png")
    plt.close(fig)

    # ---- active attacks (single machine, same code paths as the MITM) -----------------
    from securevoice.crypto_layers import CryptoError
    attacks = {}
    rcv = SecureReceiver(keys); good = sender.encrypt(b"x" * 1000); rcv.decrypt(good)
    for name, fn in {
        "bit_flip": lambda: rcv.decrypt(_flip(sender.encrypt(b"y" * 1000), 40)),
        "replay": lambda: rcv.decrypt(good),
        "truncation": lambda: rcv.decrypt(sender.encrypt(b"q" * 100)[:30]),
    }.items():
        try:
            fn(); attacks[name] = "ACCEPTED"
        except CryptoError as e:
            attacks[name] = type(e).__name__
    res["active_attacks_local"] = attacks

    (OUT / "results.json").write_text(json.dumps(res, indent=2, default=float))
    print(json.dumps(res, indent=2, default=float))


if __name__ == "__main__":
    main()
