# Live 3-laptop run: step-by-step guide

Three people, three laptops:

| Laptop | Role | Runs |
|---|---|---|
| **Laptop 1** | Source (talks first) | `python -m securevoice.gui` |
| **Laptop 2** | Man in the middle (attacker) | `python -m securevoice.gui --mitm` |
| **Laptop 3** | Destination (listens, replies) | `python -m securevoice.gui` |

Both voice laptops send **only to Laptop 2's IP**. Laptop 2 relays to the real destination
and attacks the traffic on the way.

```
Laptop 1 --(to L2:12347)--> Laptop 2 --(to L3:12347)--> Laptop 3
Laptop 1 <--(to L1:12347)-- Laptop 2 <--(to L2:12348)-- Laptop 3
```

Every command line below is a command line terminal (Windows: **PowerShell**,
macOS/Linux: **Terminal**) opened **inside the project folder**.

---

## Part A - The day before (all three laptops, ~15 min)

1. **Install Python 3.10 or newer** from python.org. On Windows tick **"Add python.exe to PATH"**
   and keep **"tcl/tk and IDLE"** ticked (that is the GUI library).
   Linux only: `sudo apt install python3-tk python3-venv libportaudio2`.
2. **Get the code:**
   ```bash
   git clone https://github.com/Marwan-Ismail13/Computer-Security
   cd Computer-Security
   ```
3. **Create the environment and install packages:**
   ```bash
   python -m venv .venv
   .venv\Scripts\activate          # Windows
   source .venv/bin/activate       # macOS / Linux
   pip install -r requirements.txt
   ```
   Every time you open a new terminal later: `cd Computer-Security`, then the `activate` line again.
4. **Check that everything works on this laptop alone:**
   ```bash
   python -m pytest -q             # expect: 47 passed
   python -m securevoice.demo_local
   ```
5. **Check the GUI opens:** `python -m securevoice.gui` (close it again).
6. **Laptops 1 and 3 only - check the microphone and speaker:** record a few seconds in any
   voice-recorder app and play it back. On Windows, make sure desktop apps may use the microphone
   (Settings > Privacy & security > Microphone > "Let desktop apps access your microphone").

---

## Part B - Keys (Laptops 1 and 3, ~5 min, can be done the day before)

Laptop 2 needs **no keys**: it is the attacker and is not supposed to have any.

**Laptop 1**
1. `python -m securevoice.gui`
2. *This laptop:* type `laptop1`, click **Generate keys**.
   This creates `keys/laptop1_private.pem` (secret, never share) and `keys/laptop1_public.pem`.
3. Send `keys/laptop1_public.pem` to Laptop 3 (USB stick, WhatsApp, email, all fine,
   public keys are public). **Never send the `_private.pem` file.**

**Laptop 3**
1. `python -m securevoice.gui`
2. *This laptop:* type `laptop3`, click **Generate keys**.
3. Send `keys/laptop3_public.pem` to Laptop 1.

**Both**: put the file you received into your own `keys/` folder.
The fingerprints are compared in Part D.

---

## Part C - Network (all three, ~5 min, on the day)

1. **Join the same network.** A phone hotspot is the safest choice: campus Wi-Fi often blocks
   laptop-to-laptop traffic ("client isolation").
2. **Find your IP address and write it on the board:**
   - Windows: `ipconfig` → *Wireless LAN adapter Wi-Fi* → **IPv4 Address** (e.g. `192.168.43.20`)
   - macOS: `ipconfig getifaddr en0` · Linux: `hostname -I`

   | Laptop 1 IP | Laptop 2 IP | Laptop 3 IP |
   |---|---|---|
   | ______ | ______ | ______ |
3. **Ping test** (Laptop 2 pings the others, the others ping Laptop 2):
   `ping <other IP>` - you should see replies. If not: same hotspot? firewall? (below)
4. **Firewall (Windows):** the first time the GUI starts listening, Windows asks to allow Python.
   Tick **Private networks** and click **Allow**. If you missed it, set the hotspot as a
   *Private* network or allow Python in *Windows Defender Firewall > Allow an app*.

---

## Part D - Start the apps (on the day)

Start **Laptop 2 first**, then Laptop 3, then Laptop 1.

### Laptop 2 - MITM
1. `python -m securevoice.gui --mitm`
2. *Laptop 1 IP* = Laptop 1's IP, *Laptop 3 IP* = Laptop 3's IP.
   Leave ports at **12347** (L1 → L3) and **12348** (L3 → L1).
3. Attack mode: **Pass**. Click **Start relay**. The status turns to *Relaying :12347 and :12348*.

### Laptop 3 - destination
1. `python -m securevoice.gui`
2. *This laptop* `laptop3` · *Peer public key* `keys/laptop1_public.pem`
   · *Send to (IP)* = **Laptop 2's IP** · *port* **12348** · *listen* **12347**
3. Click **Start** → status *Listening on :12347*. Tick **Play automatically**.

### Laptop 1 - source
1. `python -m securevoice.gui`
2. *This laptop* `laptop1` · *Peer public key* `keys/laptop3_public.pem`
   · *Send to (IP)* = **Laptop 2's IP** · *port* **12347** · *listen* **12347**
3. Click **Start**.

### Laptops 1 and 3 - compare fingerprints (out of band)
Laptop 1 reads its **My fingerprint** aloud (first and last 8 pairs are enough);
Laptop 3 checks it matches its **Peer fingerprint**. Then the other way round.
Say it on the slide/demo: *"this is how we stop the MITM from swapping keys."*

> The app remembers these settings in `securevoice_gui.json`, so next time you only press Start.

---

## Part E - Demo script (~10 min)

Do the scenarios in this order. After each one, **Laptop 3 (or 1) reads the *Received*
table aloud**, Laptop 2 reads its *Captured sessions* line. Take a screenshot of each for the
paper (Table IV) and slides.

| # | Laptop 2 (MITM) sets mode | Who sends | How | Expected result |
|---|---|---|---|---|
| 1 | **Pass** | Laptop 1 | **Test tone** (quick connectivity check) | L3: *Verified and decrypted*, tone plays |
| 2 | **Pass** | Laptop 1 | Duration **60**, **Record & send**, speak for 1 min | L3 plays your voice; L2 logs `pass: captured ... ~60 s audio` |
| 3 | **Pass** | Laptop 3 | Duration 60, **Record & send** (reply) | L1 plays it → **both directions work** |
| 4 | Pass | - | L2 clicks **Analyze traffic** | entropy ≈ 7.99 bits/byte, chi-square *looks random*, 0 repeated blocks, est. length ≈ 60 s. Open captures → play `ciphertext_as_audio.wav`: pure noise |
| 5 | Pass | - | L2 clicks **Brute force (10 s)** | ~1-2 million keys tried, *key found: no*, ~10^63-10^64 years |
| 6 | **Tamper** | Laptop 1 | Test tone or short recording | L3: *Blocked · IntegrityError: HMAC mismatch* |
| 7 | **Replay** | Laptop 1 | Test tone | L3: 1 × *Verified*, 1 × *Blocked · ReplayError* |
| 8 | **Inject** | Laptop 1 | Test tone | L3: 1 × *Verified*, 1 × *Blocked · IntegrityError* |
| 9 | **Key swap** | Laptop 1 | Test tone | L3: *Blocked · HandshakeError: signature check failed* |
| 10 | Pass | - | L2 clicks **Replay session** | L3: *Blocked · HandshakeError* (old handshake, new challenge) |
| 11 | **Tamper** | Laptop 3 | Test tone | L1: *Blocked* → **reverse direction is protected too** |
| 12 | **Drop** | Laptop 1 | Test tone | Nothing arrives at L3 (denial of service), nothing forged accepted |
| 13 | **Pass** | Laptop 1 | Test tone | works again - the system recovers |

Tips:
- The attack mode applies to the **next** connection, so set it **before** the sender clicks.
- Use **Test tone** for attack scenarios: fast, no microphone noise. Use real 60 s voice for 2 and 3
  (the rubric asks for ~1 minute voice messages).

### Who says what (rough script)
- **Laptop 1:** "I record one minute of voice. Before it leaves my laptop it is encrypted with AES-256,
  tagged with HMAC-SHA256, and the keys are signed with my RSA key."
- **Laptop 2:** "I am the attacker. All traffic goes through me. Passively I see only random bytes
  (show analysis + noise WAV). Actively I try to flip, replay, inject and swap keys."
- **Laptop 3:** "Every packet is checked before decrypting. Here you can see each attack blocked,
  with the exact reason, while real messages still play."

---

## Part F - After the demo

1. Laptop 2: **Open captures** → copy the `captures/` folder (raw frames, `analysis.txt`,
   `ciphertext_histogram.png`, `ciphertext_as_audio.wav`) for the report.
2. Fill **Table IV** in `docs/SecureVoice_IEEE_Paper.docx` and the *[add live results]* box on
   slide 9 of `docs/SecureVoice_Presentation.pptx`.
3. Optional: re-run the statistics on your real recording:
   `python docs/experiments.py --wav inbox/<a received message>.wav`

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `send failed: timed out` / `connection refused` | Wrong IP or port; L2 not started; firewall; different networks. Ping first. |
| L2 log: `cannot reach <ip>:12347` | The *destination* laptop is not started or its firewall blocks 12347. |
| `REJECTED handshake ... signature check failed` with MITM in **Pass** | Wrong public key loaded: check *Peer public key* and compare fingerprints again. |
| `Cannot listen on port 12347` | Another copy of the app is already running - close it. |
| `Key file not found` | Run the GUI from inside the project folder, and generate keys / copy the peer's `_public.pem` into `keys/`. |
| `playback failed` / no sound | Check speaker/headphones; the message is still in the `inbox/` folder (**Open inbox**). |
| Recording is silent | Microphone permission for desktop apps (Windows privacy settings) / wrong default input device. |
| GUI does not open: `No module named tkinter` | Windows/macOS: reinstall Python from python.org with tcl/tk. Linux: `sudo apt install python3-tk`. |

Command-line fallback (same features, no GUI):
```bash
python -m securevoice.mitm --laptop1 <L1_IP> --laptop3 <L3_IP>          # Laptop 2
python -m securevoice.cli run --name laptop3 --peer-pub keys/laptop1_public.pem --peer-host <L2_IP> --peer-port 12348 --play   # Laptop 3
python -m securevoice.cli run --name laptop1 --peer-pub keys/laptop3_public.pem --peer-host <L2_IP> --peer-port 12347 --play   # Laptop 1
```
In the MITM terminal type `tamper`, `replay`, `inject`, `keyswap`, `drop`, `pass`, `analyze`,
`bruteforce`, `resend`, `status`.
