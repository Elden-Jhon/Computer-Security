# Live 3-laptop run: step-by-step guide

Three people, three laptops, **one file**: `SecureVoice.exe` (nothing else to install).

| Laptop | Role | In the app choose |
|---|---|---|
| **Laptop 1** | Source (talks first) | **Voice endpoint** |
| **Laptop 2** | Man in the middle (attacker) | **Man in the middle** |
| **Laptop 3** | Destination (listens, replies) | **Voice endpoint** |

Both voice laptops send **only to Laptop 2's IP**. Laptop 2 relays to the real destination
and attacks the traffic on the way.

```
Laptop 1 --(to L2:12347)--> Laptop 2 --(to L3:12347)--> Laptop 3
Laptop 1 <--(to L1:12347)-- Laptop 2 <--(to L2:12348)-- Laptop 3
```

---

## Part A - The day before (all three laptops, ~5 min)

1. **Download** `SecureVoice-Windows.zip` from the GitHub repo:
   *Releases* (right side of the repo page), or *Actions → build-executables → latest run → Artifacts*.
   macOS: `SecureVoice-macOS.zip`. Linux: `SecureVoice-Linux.tar.gz`.
2. **Unzip** it anywhere (Desktop is fine) and double-click **SecureVoice.exe**.
   - Windows *"Windows protected your PC"* → **More info → Run anyway** (the file is not code-signed).
   - macOS: right-click the app → **Open** → **Open**.
   - First start takes a few seconds while it unpacks.
3. On the start screen click **Run self-test**. After ~15 s you should see **All checks passed**.
   This proves encryption, networking, every attack and the audio library work on that laptop.
4. **Laptops 1 and 3 - microphone check:** record a few seconds in any voice-recorder app and play it
   back. On Windows allow desktop apps to use the microphone
   (Settings > Privacy & security > Microphone > "Let desktop apps access your microphone").

Everything the app saves goes into the **SecureVoice** folder in your user folder
(`C:\Users\<you>\SecureVoice`): `keys`, `inbox`, `captures`. The **Data folder** button opens it.

---

## Part B - Keys (Laptops 1 and 3, ~3 min, can be done the day before)

Laptop 2 needs **no keys**: it is the attacker and is not supposed to have any.

**Laptop 1**
1. Open **Voice endpoint**. Under *Identity* type `laptop1`, click **Generate keys**.
   Your fingerprint appears under *Fingerprints → Mine*.
2. Click **Export public**, save `laptop1_public.pem` somewhere, and send that file to Laptop 3
   (USB stick, WhatsApp, email: all fine, public keys are public). The private key never leaves the app's folder.

**Laptop 3**: the same with `laptop3`; send `laptop3_public.pem` to Laptop 1.

**Both**: in *Connection* click **Import…** and pick the file you received.
The *Peer* fingerprint appears in the sidebar.

---

## Part C - Network (all three, ~5 min, on the day)

1. **Join the same network.** A phone hotspot is the safest choice: campus Wi-Fi often blocks
   laptop-to-laptop traffic ("client isolation").
2. **Find your IP address and write it on the board:**
   Windows: open *Command Prompt* → `ipconfig` → *Wireless LAN adapter Wi-Fi* → **IPv4 Address**.
   macOS: `ipconfig getifaddr en0` in Terminal. Linux: `hostname -I`.

   | Laptop 1 IP | Laptop 2 IP | Laptop 3 IP |
   |---|---|---|
   | ______ | ______ | ______ |
3. **Ping test**: Laptop 2 runs `ping <Laptop 1 IP>` and `ping <Laptop 3 IP>`; you should see replies.
4. **Firewall (Windows):** the first time you click *Start listening* / *Start relay*, Windows asks
   whether SecureVoice may use the network. Tick **Private networks** and click **Allow**.
   (Missed it? Set the hotspot to *Private* in Wi-Fi settings, or allow SecureVoice in
   *Windows Security → Firewall → Allow an app*.)

---

## Part D - Start the apps (on the day)

Start **Laptop 2 first**, then Laptop 3, then Laptop 1.

### Laptop 2 - Man in the middle
1. Open SecureVoice → **Man in the middle**.
2. In the *Relay targets* sidebar, manually enter Laptop 1 and Laptop 3's IPv4 addresses. On Windows,
   run `ipconfig` on each laptop and use its IPv4 address. Leave the ports at **12347** and **12348**.
   The relay does not scan the network; only the addresses you enter are used as targets.
3. Attack mode **Pass**, then **Start relay**. The badge turns amber: *Relaying :12347 and :12348*.

### Laptop 3 - destination
1. **Voice endpoint**, name `laptop3` (keys already made, peer key imported).
2. *Security*: choose **Full · 3 layers** for the main demo (both laptops must choose the same option;
   the single-layer option is used later in Part E).
3. *Connection*: **Send to (IP)** = **Laptop 2's IP**, **Port 12348**, **Listen 12347**.
4. **Start listening** → green badge *Listening on :12347*. Leave **Auto-play** on.

### Laptop 1 - source
1. **Voice endpoint**, name `laptop1`.
2. *Security*: **Full · 3 layers** (same as Laptop 3).
3. *Connection*: **Send to (IP)** = **Laptop 2's IP**, **Port 12347**, **Listen 12347**.
4. **Start listening**.

### Laptops 1 and 3 - compare fingerprints (out of band)
Laptop 1 reads its **Mine** fingerprint aloud (4 short lines); Laptop 3 checks it matches its
**Peer** fingerprint. Then the other way round. Say on the demo:
*"this is how we stop the MITM from swapping keys."*

> The app remembers all these settings, so on the next start you only press the Start button.

---

## Part E - Demo script (~10 min)

Do the scenarios in this order. Laptop 2 sets the mode **before** the sender clicks.
After each one, read the **Inbox** row aloud (green *Verified* or red *Blocked + reason*) and take a
screenshot for Table IV of the paper and slide 9.

| # | Laptop 2 mode | Who sends | How | Expected result |
|---|---|---|---|---|
| 1 | **Pass** | Laptop 1 | **Test tone** | L3: *Verified*, tone plays |
| 2 | **Pass** | Laptop 1 | Duration **60 s** → **Record & send**, talk for a minute | L3 plays your voice; L2 *Captured sessions* shows ~1.9 MB |
| 3 | **Pass** | Laptop 3 | 60 s → **Record & send** (reply) | L1 plays it → **both directions work** |
| 4 | Pass | - | L2 **Analyze traffic** | tiles: entropy ≈ 8.0000, chi-square under 293, 0 repeated blocks, length ≈ 60 s; histogram is flat. **Captures** → play `ciphertext_as_audio.wav`: pure noise |
| 5 | Pass | - | L2 **Brute force 10 s** | keys/s and ~10^64 years; key not found |
| 6 | **Tamper** | Laptop 1 | Test tone | L3: *Blocked · IntegrityError: HMAC mismatch* |
| 7 | **Replay** | Laptop 1 | Test tone | L3: one *Verified* + one *Blocked · ReplayError* |
| 8 | **Inject** | Laptop 1 | Test tone | L3: one *Verified* + one *Blocked · IntegrityError* |
| 9 | **Key swap** | Laptop 1 | Test tone | L3: *Blocked · HandshakeError: signature check failed* |
| 10 | Pass | - | L2 **Replay session** | L3: *Blocked · HandshakeError* (old handshake, new challenge) |
| 11 | **Tamper** | Laptop 3 | Test tone | L1: *Blocked* → reverse direction is protected too |
| 12 | **Drop** | Laptop 1 | Test tone | nothing arrives at L3 (denial of service), nothing forged accepted |
| 13 | **Pass** | Laptop 1 | Test tone | works again - the system recovers |

### Part E2 - One layer vs three (the security-mode comparison)

This shows *why* the three layers matter. You switch both endpoints to the single AES-only layer and
repeat a tamper attack - this time it is **not** caught.

1. On **both** Laptop 1 and Laptop 3: click **Switch role → Voice endpoint** (to unlock the fields),
   set *Security* to **AES only · 1 layer**, type the **same passphrase** on both (e.g. `seminar-demo-2026`),
   then **Start listening** again. The status badge now reads *Listening (AES-only, 1 layer)*.
   (No key files or fingerprints are needed in this mode - the key comes from the passphrase.)
2. Laptop 2 stays as it is (the attacker does not know or care which mode is used).

| # | Laptop 2 mode | Who sends | Expected result |
|---|---|---|---|
| 14 | **Pass** | Laptop 1 (test tone) | L3: *Verified*, plays - confidentiality still works (eavesdropper on L2 sees only random bytes; **Analyze traffic** still shows entropy ≈ 8) |
| 15 | **Tamper** | Laptop 1 (test tone) | L3: **accepts the message** (plays corrupted audio), **no Blocked row** - with no HMAC the change is undetected |
| 16 | **Replay** | Laptop 1 (test tone) | L3: accepts **both** copies - no sequence/MAC to catch the replay |

Point to make: single-layer AES keeps the message *secret* but gives no *integrity* or *authenticity*.
Then switch both endpoints back to **Full · 3 layers** and show the same attacks being blocked again.

### Who says what (rough script)
- **Laptop 1:** "I record one minute of voice. Before it leaves my laptop it is encrypted with AES-256,
  tagged with HMAC-SHA256, and the session keys are signed with my RSA key."
- **Laptop 2:** "I am the attacker. All traffic goes through me. Passively I see only random bytes
  (show the tiles, the flat histogram and the noise WAV). Actively I flip, replay, inject and swap keys."
- **Laptop 3:** "Every packet is checked before decrypting. Each attack shows up as Blocked with the exact
  reason, while real messages still play."

---

## Part F - After the demo

1. Laptop 2: **Captures** → copy the folder (raw frames, `analysis.txt`, histogram, `ciphertext_as_audio.wav`).
2. Fill **Table IV** in `docs/SecureVoice_IEEE_Paper.docx` and the *[add live results]* box on slide 9.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Activity: `send failed: timed out` / `refused` | Wrong IP or port; Laptop 2 not started; firewall; different networks. Ping first. |
| Laptop 2 Activity: `cannot reach <ip>:12347` | The destination laptop has not clicked *Start listening*, or its firewall blocks it. |
| *Blocked · HandshakeError* while Laptop 2 is in **Pass** | Wrong peer key imported. Re-import and compare fingerprints. |
| `Cannot listen on port 12347` | SecureVoice is already open in another window: close it. |
| `Key file not found` | Generate keys for this laptop and **Import…** the peer's public key. |
| No sound | Check the speaker; messages are still saved: **Open** in the Inbox card. |
| Recording is silent | Microphone permission for desktop apps / wrong default input device in Windows sound settings. |
| Window too big / too small | The app scales itself to the screen; you can also maximise or resize it. |
| Self-test fails on *audio library loads* | Audio drivers missing; everything except recording still works (use **Send WAV file**). |

Developers can still run everything from source (`python -m securevoice.gui`, the command-line
`securevoice.cli` / `securevoice.mitm`); see the README.
