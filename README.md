# SecureVoice - Layered Cryptography for Voice Messages

**Course:** CS 401 Computer Security - MSA University, Fall 2026
**Team (2 students):** Marwan Ismail, _<partner name>_

## What is this project?

A Python system that sends a ~1 minute **voice message** between laptops over a network, protected by
**three cryptographic algorithms applied in sequential layers**, and then **attacks its own system**
from a Man-in-the-Middle (MITM) laptop to show what the encryption stops and why.

```
 Laptop 1 (Source)              Laptop 2 (MITM)               Laptop 3 (Destination)
 record voice                   passive: sniff + analyse      receive
 RSA handshake  ------------->  active: modify / replay /  -> verify HMAC + sequence
 AES-256-CBC encrypt            inject                        AES-256-CBC decrypt
 HMAC-SHA256 tag                                              play voice
        <------------------ works in both directions ------------------>
```

## The three layers

| Layer | Algorithm | Job | Stops |
|------:|-----------|-----|-------|
| 1 | **RSA-2048** (OAEP encryption + PSS signature) | Deliver the session keys and authenticate the sender | Key theft, fake-key MITM |
| 2 | **AES-256-CBC** (random IV per packet) | Encrypt the voice data | Eavesdropping (passive attack) |
| 3 | **HMAC-SHA256** + sequence number (encrypt-then-MAC) | Detect any change, reorder or replay | Tampering, injection, replay (active attack) |

Packet format: `| seq 8B | IV 16B | ciphertext | HMAC tag 32B |`. The HMAC is verified **before** anything is decrypted.
Each direction uses its own session keys, so a packet cannot be reflected back at its sender.

## Repository layout

```
securevoice/
  crypto_layers.py   the 3 layers: RSA handshake, AES-256-CBC, HMAC-SHA256
  protocol.py        length-prefixed TCP frames
  node.py            listener + sender, full duplex
  audio.py           record / play / test-tone WAV
  keygen.py          RSA key pair per laptop
  cli.py             command-line app for Laptop 1 / Laptop 3
  gui.py             desktop app (CustomTkinter): role picker, endpoint and MITM views
  selftest.py        built-in end-to-end check (SecureVoice --selftest)
  paths.py           where keys / inbox / captures are stored
  icons.py           app icons drawn with Pillow
packaging/           PyInstaller spec, icon, build_windows.bat, build.sh
.github/workflows/   builds the Windows / macOS / Linux executables
  mitm.py            Laptop 2: relay + passive and active attacks
  cryptanalysis.py   entropy, chi-square, pattern, brute-force, traffic analysis
  demo_local.py      one-machine demo of the layers and 3 attacks
tests/               47 pytest cases (27 unit, 20 integration incl. 3-node MITM)
docs/
  LIVE_RUN_GUIDE.md             step-by-step guide for the 3-laptop demo
  SecureVoice_IEEE_Paper.docx   paper (IEEE conference format)
  SecureVoice_Presentation.pptx 10-slide presentation
  experiments.py                reproduces docs/results.json and the charts
  figures/                      charts, diagrams, GUI screenshots, demo GIF
keys/                RSA keys (private keys are git-ignored)
```

## Download and run (no Python needed)

SecureVoice ships as **one executable file** with Python and every library inside it.

1. Open the repository's **Releases** page (or the latest run under **Actions → build-executables
   → Artifacts**) and download `SecureVoice-Windows.zip` (or `-macOS.zip` / `-Linux.tar.gz`).
2. Unzip and double-click **SecureVoice.exe**. Windows SmartScreen may say *"Windows protected your PC"*
   because the file is not code-signed: click **More info → Run anyway**. On macOS: right-click → **Open**.
3. Choose **Voice endpoint** (Laptop 1 / 3) or **Man in the middle** (Laptop 2).
   **Run self-test** on the start screen checks the whole system on that laptop in ~15 seconds.

Keys, received messages and captures are stored in a `SecureVoice` folder in your home folder
(for example `C:\Users\<you>\SecureVoice`). The **Data folder** button opens it.

### Building the executable

GitHub builds it automatically: every push to `main` runs `.github/workflows/build.yml` on Windows,
macOS and Linux, runs the tests, builds with PyInstaller, runs the built app's `--selftest`, and
uploads the result. Pushing a tag (`git tag v1.0 && git push origin v1.0`) also attaches the files
to a GitHub Release.

To build by hand: `packaging\build_windows.bat` on Windows, `packaging/build.sh` on macOS/Linux
(only the person building needs Python). PyInstaller can only build for the OS it runs on.

## Quick start (from source)

```bash
git clone https://github.com/Marwan-Ismail13/Computer-Security
cd Computer-Security
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -q                  # 47 tests
python -m securevoice.demo_local     # see encryption + attacks being blocked
python -m securevoice.gui            # desktop app (role picker)
python -m securevoice.gui --mitm     # straight to the attacker view (Laptop 2)
python -m securevoice.selftest       # 3-node self-test incl. every attack
```

## Running on the 3 laptops

Full walkthrough for each of the three people: **[docs/LIVE_RUN_GUIDE.md](docs/LIVE_RUN_GUIDE.md)**.

In short: Laptops 1 and 3 generate keys in the GUI, swap `*_public.pem` files and compare
fingerprints aloud. Laptop 2 starts the MITM relay; it **auto-detects the other two laptops**
on the hotspot, so the IPs are filled in for you (editable, with a Rescan button). Laptop 1 sends to
`<Laptop 2 IP>:12347` and Laptop 3 sends to `<Laptop 2 IP>:12348`; the MITM forwards each to
the other laptop and attacks in the selected mode (pass, tamper, replay, inject, key swap, drop).

### Security modes (on each endpoint)

Each endpoint picks one of two modes, under *Security* (both laptops must choose the same one):

- **Full · 3 layers** (default) — RSA-2048 key exchange + AES-256-CBC + HMAC-SHA256. Every attack is
  detected and rejected.
- **AES only · 1 layer** — just AES-256-CBC, with the key derived from a shared passphrase (PBKDF2);
  no RSA and no HMAC. The message stays secret from an eavesdropper, but there is no integrity or
  authenticity, so a man in the middle can tamper, inject or replay **undetected**. This mode exists to
  show, side by side, why the three layers are needed. From the CLI: `--mode aes --passphrase "<words>"`.

## MITM attacks

| Mode / action | Kind | What happens | Result at destination |
|---|---|---|---|
| pass + Analyze | passive | entropy, chi-square, repeated blocks, size leak, ciphertext played as audio | nothing learned except size/timing |
| Brute force | passive | known-plaintext ("RIFF....WAVE") AES-256 key search | ~10^64 years |
| tamper | active | flip 1 bit in the ciphertext | IntegrityError |
| replay | active | send the same packet twice | ReplayError (1 copy kept) |
| inject | active | add a forged packet | IntegrityError |
| keyswap | active | replace the handshake with MITM keys | HandshakeError |
| Replay session | active | replay a recorded handshake on a new connection | HandshakeError |
| drop | active | swallow packets | message lost (DoS, cannot be prevented by crypto) |

## Roadmap

- [x] Choose algorithms, project structure, README
- [x] Crypto layers (RSA handshake, AES-CBC, HMAC-SHA256, replay protection)
- [x] Unit tests (27 cases)
- [x] TCP networking with framing, both directions, replay-proof handshake
- [x] Audio record / play (`sounddevice`) and command-line app
- [x] Related articles (12 references in the paper)
- [x] GUI (CustomTkinter, light/dark) for endpoints and MITM
- [x] Standalone executables (PyInstaller) for Windows, macOS, Linux + built-in self-test
- [x] Integration tests (20 cases, incl. 3-node source → MITM → destination)
- [x] MITM laptop: passive attack (sniffing, statistics, pattern, brute force, traffic analysis)
- [x] MITM laptop: active attack (tamper, replay, inject, key swap, session replay, drop)
- [x] Selectable security: full 3 layers vs single AES-only layer (passphrase), for comparison
- [x] MITM auto-detects the two laptops on the hotspot (no manual IP entry)
- [ ] Final test on 3 laptops with 1 minute voice messages (see docs/LIVE_RUN_GUIDE.md)
- [x] PowerPoint (10 slides) and IEEE-format paper (fill in live results + partner name)
- [ ] Submit 2 days before the discussion

## Security notes / limitations

- Public keys must be exchanged and their **fingerprints compared out-of-band** (pinned keys). Without this,
  no scheme can stop an active MITM from substituting keys.
- The receiver sends a random challenge on every connection and the sender signs it into the handshake,
  so a recorded handshake + packets cannot be replayed on a new connection (tested).
- Educational project - not audited for production use.
