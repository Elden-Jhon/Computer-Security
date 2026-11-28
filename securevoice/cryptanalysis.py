"""Cryptanalysis tools used by the MITM laptop (passive attack).

Everything here works ONLY on what an eavesdropper can see on the wire:
packet bytes, sizes and timing.  No key material is needed, except in
`reduced_keyspace_bruteforce`, which is an offline experiment that deliberately
"leaks" most of the key to show how the attack time grows with key size.

Techniques:
    * statistical attack  - Shannon entropy, byte histogram, chi-square test,
                            adjacent-byte correlation
    * pattern attack      - repeated 16-byte ciphertext blocks (ECB-style leaks),
                            identical packets for identical plaintext
    * brute force         - known-plaintext key search on the first AES block
                            (every WAV file starts with "RIFF....WAVE")
    * traffic analysis    - what still leaks: sizes -> message duration, timing
"""
from __future__ import annotations

import io
import math
import os
import struct
import time
import wave
from collections import Counter
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .crypto_layers import IV_LEN, SEQ_LEN, TAG_LEN

CHI2_CRITICAL_255_DF = 293.25    # chi-square critical value, 255 dof, alpha = 0.05
WAV_KNOWN = {0: b"RIFF", 8: b"WAVE"}   # known plaintext inside the first 16 bytes
BYTES_PER_SECOND = 16000 * 2           # 16 kHz, 16-bit mono (see audio.py)


# ------------------------------------------------------------ statistics
def _counts(data: bytes):
    import numpy as np
    return np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)


def shannon_entropy(data: bytes) -> float:
    """Bits of information per byte (8.0 = perfectly random)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(int(c) / n * math.log2(int(c) / n) for c in _counts(data) if c)


def byte_histogram(data: bytes) -> list[int]:
    return [int(c) for c in _counts(data)]


def chi_square_uniform(data: bytes) -> float:
    """Chi-square statistic against a uniform byte distribution."""
    if not data:
        return 0.0
    expected = len(data) / 256
    return sum((c - expected) ** 2 / expected for c in byte_histogram(data))


def serial_correlation(data: bytes) -> float:
    """Correlation between each byte and the next one (0 = no relation)."""
    if len(data) < 3:
        return 0.0
    import numpy as np
    a = np.frombuffer(data, dtype=np.uint8).astype(np.float64)
    x, y = a[:-1], a[1:]
    if x.std() == 0 or y.std() == 0:
        return 1.0
    return float(np.corrcoef(x, y)[0, 1])


def repeated_blocks(data: bytes, block: int = 16) -> int:
    """How many 16-byte blocks appear more than once (ECB would leak these)."""
    blocks = Counter(data[i:i + block] for i in range(0, len(data) - block + 1, block))
    return sum(c - 1 for c in blocks.values() if c > 1)


# ------------------------------------------------------------ packets
@dataclass
class Packet:
    seq: int
    iv: bytes
    ciphertext: bytes
    tag: bytes


def parse_packet(packet: bytes) -> Packet:
    seq = struct.unpack(">Q", packet[:SEQ_LEN])[0]
    iv = packet[SEQ_LEN:SEQ_LEN + IV_LEN]
    return Packet(seq, iv, packet[SEQ_LEN + IV_LEN:-TAG_LEN], packet[-TAG_LEN:])


def estimated_duration(ciphertext_len: int) -> float:
    """Traffic analysis: the size alone reveals roughly how long the message is."""
    return max(0.0, (ciphertext_len - 44) / BYTES_PER_SECOND)


def ciphertext_as_wav(ciphertext: bytes) -> bytes:
    """What the attacker 'hears' if they play the captured bytes as audio."""
    pcm = ciphertext[: len(ciphertext) // 2 * 2]
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(16000)
        w.writeframes(pcm)
    return buf.getvalue()


# ------------------------------------------------------------ brute force
def _matches_known_wav(key: bytes, iv: bytes, first_block: bytes) -> bool:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    plain = bytes(a ^ b for a, b in zip(dec.update(first_block), iv))
    return all(plain[o:o + len(v)] == v for o, v in WAV_KNOWN.items())


@dataclass
class BruteForceResult:
    tried: int
    seconds: float
    found_key: bytes | None
    keyspace_bits: int
    rate: float = field(init=False)
    years_full_keyspace: float = field(init=False)

    def __post_init__(self):
        self.rate = self.tried / self.seconds if self.seconds else 0.0
        avg_tries = 2 ** (self.keyspace_bits - 1)          # on average half the space
        self.years_full_keyspace = (avg_tries / self.rate / 31_557_600) if self.rate else math.inf


def bruteforce_aes256(iv: bytes, ciphertext: bytes, seconds: float = 10.0,
                      on_progress=None) -> BruteForceResult:
    """Real attack the MITM can run: try random 256-bit keys for `seconds`,
    using the known WAV header as the test.  It will (essentially) never succeed;
    the measured speed is used to estimate how long the full search would take."""
    first = ciphertext[:16]
    tried, start = 0, time.perf_counter()
    end = start + seconds
    found = None
    while time.perf_counter() < end:
        for _ in range(2000):
            k = os.urandom(32)
            tried += 1
            if _matches_known_wav(k, iv, first):
                found = k
                break
        if found:
            break
        if on_progress:
            on_progress(tried)
    return BruteForceResult(tried, time.perf_counter() - start, found, 256)


def reduced_keyspace_bruteforce(iv: bytes, ciphertext: bytes, true_key: bytes,
                                unknown_bits: int) -> BruteForceResult:
    """Experiment only: the attacker is GIVEN all but `unknown_bits` bits of the key.
    Shows exponential growth of attack time with key length."""
    if not 1 <= unknown_bits <= 32:
        raise ValueError("unknown_bits must be 1..32 for a feasible experiment")
    base = int.from_bytes(true_key, "big") >> unknown_bits << unknown_bits
    first = ciphertext[:16]
    start = time.perf_counter()
    found, tried = None, 0
    for guess in range(2 ** unknown_bits):
        k = (base | guess).to_bytes(32, "big")
        tried += 1
        if _matches_known_wav(k, iv, first):
            found = k
            break
    return BruteForceResult(tried, time.perf_counter() - start, found, unknown_bits)


# ------------------------------------------------------------ report
@dataclass
class Analysis:
    bytes_total: int
    entropy: float
    chi_square: float
    looks_uniform: bool
    correlation: float
    repeated_blocks: int
    est_duration_s: float
    packets: int
    distinct_ivs: int

    def lines(self) -> list[str]:
        return [
            f"captured ciphertext      : {self.bytes_total:,} bytes in {self.packets} packet(s)",
            f"Shannon entropy          : {self.entropy:.4f} bits/byte (8.0 = random)",
            f"chi-square vs uniform    : {self.chi_square:.1f} "
            f"({'looks random' if self.looks_uniform else 'NOT uniform'}, limit {CHI2_CRITICAL_255_DF})",
            f"adjacent-byte correlation: {self.correlation:+.4f} (0 = no pattern)",
            f"repeated 16-byte blocks  : {self.repeated_blocks} (pattern attack)",
            f"distinct IVs             : {self.distinct_ivs}/{self.packets}",
            f"leak: est. audio length  : {self.est_duration_s:.1f} s (from size only)",
        ]


def analyze_packets(packets: list[bytes]) -> Analysis:
    parsed = [parse_packet(p) for p in packets if len(p) > SEQ_LEN + IV_LEN + TAG_LEN]
    ct = b"".join(p.ciphertext for p in parsed)
    chi = chi_square_uniform(ct)
    return Analysis(
        bytes_total=len(ct),
        entropy=shannon_entropy(ct),
        chi_square=chi,
        looks_uniform=chi < CHI2_CRITICAL_255_DF,
        correlation=serial_correlation(ct),
        repeated_blocks=repeated_blocks(ct),
        est_duration_s=sum(estimated_duration(len(p.ciphertext)) for p in parsed),
        packets=len(parsed),
        distinct_ivs=len({p.iv for p in parsed}),
    )


def save_histogram(plain: bytes | None, cipher: bytes, path) -> bool:
    """Byte histogram chart (plaintext vs ciphertext).  Returns False without matplotlib."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    panels = [("Captured ciphertext", cipher, "#2a78d6")]
    if plain:
        panels.insert(0, ("Plaintext audio (reference)", plain, "#eb6834"))
    fig, axes = plt.subplots(1, len(panels), figsize=(5 * len(panels), 3), dpi=150)
    axes = axes if len(panels) > 1 else [axes]
    for ax, (title, data, color) in zip(axes, panels):
        ax.bar(range(256), byte_histogram(data), width=1.0, color=color)
        ax.set_title(f"{title}\nentropy {shannon_entropy(data):.3f} bits/byte", fontsize=9)
        ax.set_xlabel("byte value", fontsize=8)
        ax.set_ylabel("count", fontsize=8)
        ax.tick_params(labelsize=7)
        ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return True
