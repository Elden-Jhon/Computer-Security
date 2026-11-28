// Builds docs/SecureVoice_IEEE_Paper.docx (IEEE conference layout: two columns, Times 10 pt).
//   node docs/build_paper.js        (needs: npm install docx; reads docs/results.json + docs/figures)
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, AlignmentType,
  WidthType, BorderStyle, ShadingType, SectionType, LevelFormat, Footer, PageNumber,
} = require("docx");

const D = __dirname;
const R = JSON.parse(fs.readFileSync(path.join(D, "results.json"), "utf8"));
const FONT = "Times New Roman";
const t = (text, o = {}) => new TextRun({ text, font: FONT, size: o.size || 20, ...o });
const P = (runs, o = {}) => new Paragraph({
  children: typeof runs === "string" ? [t(runs)] : runs,
  alignment: AlignmentType.JUSTIFIED, spacing: { after: 60, line: 228 },
  indent: o.noIndent ? undefined : { firstLine: 202 }, ...o,
});
let secN = 0;
const ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX"];
const H1 = (text) => new Paragraph({
  children: [t(`${ROMAN[secN++]}. `, { smallCaps: true }), t(text, { smallCaps: true })],
  alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
});
const H2 = (text) => new Paragraph({
  children: [t(text, { italics: true })], spacing: { before: 100, after: 60 }, keepNext: true,
});
const EQ = (runs, n) => new Paragraph({
  children: [...runs, t(`\t(${n})`)], tabStops: [{ type: "right", position: 4980 }],
  alignment: AlignmentType.LEFT, indent: { left: 240 }, spacing: { before: 40, after: 60 },
});
const it = (s) => t(s, { italics: true });
const sub = (s) => t(s, { italics: true, subScript: true });

function figure(file, w, caption, n) {
  const png = fs.readFileSync(path.join(D, "figures", file));
  const W = png.readUInt32BE(16), H = png.readUInt32BE(20);
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 80, after: 40 }, keepNext: true,
      children: [new ImageRun({ type: "png", data: png, transformation: { width: w, height: Math.round(w * H / W) },
        altText: { title: caption, description: caption, name: file } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 120 },
      children: [t(`Fig. ${n}.  `, { size: 16 }), t(caption, { size: 16 })] }),
  ];
}

const border = { style: BorderStyle.SINGLE, size: 4, color: "000000" };
const none = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
function table(caption, n, headers, rows, widths) {
  const total = widths.reduce((a, b) => a + b, 0);
  const cell = (text, w, head, last) => new TableCell({
    width: { size: w, type: WidthType.DXA },
    margins: { top: 30, bottom: 30, left: 60, right: 60 },
    shading: head ? { type: ShadingType.CLEAR, fill: "EDEDED", color: "auto" } : undefined,
    borders: { top: head ? border : none, bottom: head || last ? border : none, left: none, right: none },
    children: [new Paragraph({ keepNext: !last, children: [t(text, { size: 16, bold: head })] })],
  });
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 20 }, keepNext: true,
      children: [t(`TABLE ${ROMAN[n - 1]}`, { size: 16 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, keepNext: true,
      children: [t(caption, { size: 16, smallCaps: true })] }),
    new Table({
      width: { size: total, type: WidthType.DXA }, columnWidths: widths, alignment: AlignmentType.CENTER,
      rows: [new TableRow({ tableHeader: true, children: headers.map((h, i) => cell(h, widths[i], true, false)) }),
        ...rows.map((r, ri) => new TableRow({ cantSplit: true,
          children: r.map((c, i) => cell(c, widths[i], false, ri === rows.length - 1)) }))],
    }),
    new Paragraph({ spacing: { after: 80 }, children: [] }),
  ];
}
const bullet = (runs) => new Paragraph({ numbering: { reference: "b", level: 0 },
  alignment: AlignmentType.JUSTIFIED, spacing: { after: 40, line: 228 },
  children: typeof runs === "string" ? [t(runs)] : runs });

// ------------------------------------------------------------------ numbers
const st = R.statistics, tm = R.timing_ms, bf = R.bruteforce, sz = R.sizes;
const SUP = { "0": "⁰", "1": "¹", "2": "²", "3": "³", "4": "⁴", "5": "⁵", "6": "⁶", "7": "⁷", "8": "⁸", "9": "⁹", "-": "⁻" };
const sup = (n) => String(n).split("").map((c) => SUP[c]).join("");
const sci = (x) => { const [m, e] = x.toExponential(1).split("e"); return `${m} × 10${sup(Number(e))}`; };
const kps = bf.keys_per_second.toLocaleString("en-US");

// ------------------------------------------------------------------ front matter
const front = [
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 160 },
    children: [t("SecureVoice: Three-Layer Cryptographic Protection of Voice Messages and Its Cryptanalysis by a Man-in-the-Middle", { size: 44 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 },
    children: [t("Marwan Ismail", { size: 22 }), t("          "), t("[Partner Name]", { size: 22 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 },
    children: [t("Faculty of Computer Science, October University for Modern Sciences and Arts (MSA), Giza, Egypt", { size: 18, italics: true })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 },
    children: [t("[email 1]@msa.edu.eg, [email 2]@msa.edu.eg", { size: 18 })] }),
];

// ------------------------------------------------------------------ body
let fig = 1, tab = 1;
const body = [
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 80, line: 216 }, children: [
    t("Abstract", { bold: true, italics: true, size: 18 }),
    t("—This paper presents SecureVoice, a Python system that sends one-minute voice messages between laptops over TCP sockets, protected by three cryptographic algorithms applied in sequential layers: RSA-2048 for authenticated key transport, AES-256 in CBC mode for confidentiality, and HMAC-SHA256 with sequence numbers for integrity and replay protection, combined in the encrypt-then-MAC order. A third laptop acts as a man in the middle (MITM): it relays all traffic and mounts passive attacks (statistical, pattern and brute-force cryptanalysis, traffic analysis) and active attacks (bit-flipping, packet replay, injection, key substitution, session replay and packet dropping). The captured ciphertext has an entropy of ", { bold: true, size: 18 }),
    t(`${st.ciphertext.entropy_bits_per_byte.toFixed(4)} bits/byte and passes a chi-square uniformity test, a measured brute-force rate of ${kps} keys/s implies about ${sci(bf["years_avg_2^256"])} years for the 256-bit key, and every active modification is rejected before decryption. ${47} automated tests, including a three-node integration test reproducing the laptop topology, all pass. Only message size, timing and availability remain exposed to the attacker.`, { bold: true, size: 18 }),
  ] }),
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 120 }, children: [
    t("Index Terms", { bold: true, italics: true, size: 18 }),
    t("—AES, RSA, HMAC, encrypt-then-MAC, secure voice, man-in-the-middle, cryptanalysis, socket programming.", { bold: true, size: 18 }),
  ] }),

  H1("Introduction"),
  P("Voice messages travel over shared networks such as campus Wi-Fi and mobile hotspots, where any device on the path can capture or alter packets. A man-in-the-middle (MITM) attacker, positioned between two parties who believe they talk directly, is one of the best-known threats in network security [1]. Encryption alone answers only part of this threat: it hides content from a passive listener, but without authentication an active attacker can still modify, replay or forge traffic, and without authenticated key exchange it can simply substitute its own keys."),
  P("The CS 401 course project asks for a combination of three cryptographic algorithms in sequential layers, implemented in software, tested on a network of three laptops (source, MITM and destination) with one-minute voice messages in both directions, and attacked with passive and active cryptanalysis. We answer with SecureVoice. Its contributions are: (i) a three-layer design in which each layer stops a distinct class of attack; (ii) a full-duplex socket implementation with a minimal desktop GUI; (iii) a MITM tool that relays traffic between the endpoints and performs six attack modes plus offline cryptanalysis; and (iv) a measured evaluation of what the attacker can and cannot learn."),
  P("Section II reviews related work. Section III presents the model and implementation, Section IV the cryptanalysis, Section V the tests and Section VI the limitations. Section VII concludes."),

  H1("Related Work"),
  P("Conti, Dragoni and Lesyk survey MITM attacks across network layers and classify them by impersonation technique, concluding that mutual authentication of endpoints and keys is the general countermeasure [1]. Pekerti, Sasongko and Indrayanto review end-to-end secure voice communication, comparing cryptographic, steganographic and chaotic approaches and the evaluation metrics used for them [2]; we reuse their statistical metrics (entropy, histogram and correlation)."),
  P("Radmand and Talevski measured the effect of encryption on VoIP quality and found that ciphers add latency and packet loss when bandwidth is short [3]. Son, Nahm and Kim built a VoIP encryption module that encrypts voice with AES-128 and exchanges the key with RSA [4], the same hybrid pattern as our first two layers. The standard for real-time media, SRTP, also pairs AES encryption with an HMAC authentication tag and a replay window [10]."),
  P("For the order of the symmetric layers we follow Bellare and Namprempre, who prove that encrypt-then-MAC is the generic composition that preserves both privacy and ciphertext integrity [5], and Krawczyk, who shows the other orders can fail [6]. Verifying the MAC before decrypting also removes the CBC padding-oracle attack described by Vaudenay [11]. AES, CBC mode, RSA-OAEP/PSS and HMAC are specified in [7], [12], [8] and [9]."),

  H1("System Design and Implementation"),
  H2("A. Threat Model"),
  P("The attacker controls Laptop 2, which sits on the network path between Laptop 1 (source) and Laptop 3 (destination). It can read, delay, drop, modify, reorder, replay and inject any byte and can open its own connections. It does not know either endpoint's RSA private key. The endpoints exchange public keys once in advance and confirm their SHA-256 fingerprints over an independent channel (in person or by voice), which is the standard pinned-key assumption."),
  H2("B. Three-Layer Cryptographic Model"),
  P("Let A be the sender and B the receiver, with RSA key pairs (pk, sk). For every connection, B first sends a fresh 16-byte random challenge N. A then generates two independent 256-bit session keys and transports them (Layer 1):", { noIndent: false }),
  EQ([it("K"), sub("e"), t(", "), it("K"), sub("m"), t(" ← random(32 B);   "), it("W"), t(" = RSA-OAEP"), sub("pkB"), t("("), it("K"), sub("e"), t(" ∥ "), it("K"), sub("m"), t(")")], 1),
  EQ([it("S"), t(" = RSA-PSS-Sign"), sub("skA"), t("("), it("W"), t(" ∥ "), it("N"), t("),   handshake = "), it("W"), t(" ∥ "), it("S")], 2),
  P("B verifies S with A's pinned public key before it decrypts W, so a handshake signed by anyone else, or bound to an old challenge, is rejected. Each voice message P with sequence number i is then encrypted (Layer 2) and authenticated (Layer 3):"),
  EQ([it("C"), t(" = AES-256-CBC"), sub("Ke"), t("(PKCS7("), it("P"), t("), "), it("IV"), t("),  "), it("IV"), t(" ← random")], 3),
  EQ([it("T"), t(" = HMAC-SHA256"), sub("Km"), t("("), it("i"), t(" ∥ "), it("IV"), t(" ∥ "), it("C"), t(")")], 4),
  EQ([t("packet = "), it("i"), t(" ∥ "), it("IV"), t(" ∥ "), it("C"), t(" ∥ "), it("T")], 5),
  P("The receiver recomputes T in constant time and checks that i is greater than the last accepted number; only then does it decrypt. Each direction runs its own handshake, so the two directions never share keys and a packet cannot be reflected back to its sender. Table I maps each layer to the attacks it stops."),
  ...table("Role of each layer", tab++, ["Layer", "Algorithm", "Protects against"], [
    ["1", "RSA-2048, OAEP + PSS", "key theft, key substitution, session replay"],
    ["2", "AES-256-CBC, random IV", "eavesdropping, statistical and pattern analysis"],
    ["3", "HMAC-SHA256 + sequence no.", "modification, injection, replay, truncation"],
  ], [600, 1900, 2500]),
  H2("C. Protocol, Packet Format and Network"),
  P(`Messages travel over TCP sockets as length-prefixed frames (1-byte type, 4-byte length): CHALLENGE, HANDSHAKE and MESSAGE. Fig. ${fig} shows the packet layout. A 60 s, 16 kHz, 16-bit mono recording is ${sz.plaintext_bytes.toLocaleString("en-US")} bytes; the packet adds ${sz.overhead_bytes} bytes and the handshake is ${sz.handshake_bytes} bytes.`),
  ...figure("packet_format.png", 330, "Packet format (encrypt-then-MAC).", fig++),
  P(`Every laptop runs a listener (server socket bound to 0.0.0.0, port 12347) and a sender (client socket), each in its own thread, which gives full-duplex operation. In the three-laptop test both endpoints send to the MITM, which relays port 12347 to Laptop 3 and port 12348 to Laptop 1 (Fig. ${fig}).`),
  ...figure("architecture.png", 330, "Three-laptop topology and per-connection protocol.", fig++),
  H2("D. Implementation and GUI"),
  P(`SecureVoice is written in Python 3 using socket and threading for networking, the cryptography library for RSA, AES and HMAC, and sounddevice for recording and playback. The GUI is built with CustomTkinter (Fig. ${fig}) and is packaged with PyInstaller into a single executable for Windows, macOS and Linux, so the laptops in the test need no Python installation; a built-in self-test runs the full three-node exchange and every attack on the target machine. It generates keys, shows both fingerprints for comparison, records and sends a message in one click and lists every received message as verified or blocked with the reason. A matching MITM window selects the attack mode and runs the cryptanalysis.`),
  ...figure("gui_endpoint.png", 300, "Destination GUI after a pass, tamper, replay and key-swap attempt.", fig++),

  H1("Cryptanalysis by the MITM"),
  H2("A. Passive Attack"),
  P(`The MITM relays traffic unchanged and stores every frame. We then apply three standard cryptanalysis techniques plus traffic analysis. Statistical attack: the byte distribution of the captured ciphertext is compared with that of the plaintext audio (Fig. ${fig}, Table ${ROMAN[tab - 1]}). The ciphertext reaches ${st.ciphertext.entropy_bits_per_byte.toFixed(4)} of a possible 8 bits/byte. Its chi-square statistic of ${st.ciphertext.chi_square} is below the 5% critical value of 293.25 for 255 degrees of freedom, so it is indistinguishable from uniform random bytes. The audio input is a 60 s synthetic speech-like signal; a real recording can be substituted with docs/experiments.py --wav.`),
  ...figure("byte_histograms.png", 330, "Byte histograms: plaintext voice vs. captured ciphertext.", fig++),
  ...table("Statistics of plaintext and ciphertext", tab++, ["Metric", "Plaintext", "Ciphertext"], [
    ["Entropy (bits/byte)", String(st.plaintext_audio.entropy_bits_per_byte), String(st.ciphertext.entropy_bits_per_byte)],
    ["Chi-square (crit. 293.25)", st.plaintext_audio.chi_square.toExponential(2), String(st.ciphertext.chi_square)],
    ["Adjacent-byte correlation", String(st.plaintext_audio.serial_correlation), String(st.ciphertext.serial_correlation)],
    ["Repeated 16-byte blocks", String(st.plaintext_audio.repeated_16B_blocks), String(st.ciphertext.repeated_16B_blocks)],
  ], [2300, 1350, 1350]),
  P("Pattern attack: ECB mode would map equal plaintext blocks to equal ciphertext blocks. We encrypted 1,000 identical blocks and found 0 repeated ciphertext blocks, and the same message sent three times produced three different packets, because each packet has a fresh random IV."),
  P(`Brute-force attack: every WAV file starts with the known bytes "RIFF" and "WAVE", so a key guess can be tested on the first block alone. Our implementation tests ${kps} keys/s on one CPU core. To show the scaling we gave the attacker all but k bits of the key: the mean search time doubles with each extra bit (Fig. ${fig}). At the measured rate, the average search of 2²⁵⁵ keys takes about ${sci(bf["years_avg_2^256"])} years; even a 2¹²⁸ search would take ${sci(bf["years_avg_2^128"])} years. RSA-2048 offers about 112-bit security and its private key never crosses the network.`),
  ...figure("bruteforce.png", 330, "Known-plaintext brute force on reduced key spaces.", fig++),
  P("Traffic analysis: encryption does not hide message length or timing. The ciphertext size reveals the recording length to within a fraction of a second (1,920,104 bytes ≈ 60 s), and the attacker sees which IP addresses talk and when."),
  H2("B. Active Attacks"),
  P("Table III lists the active attacks the MITM performs against the live connection and the destination's response. Every forgery is detected before decryption, and a legitimate packet that arrives with an attack (replay, inject) is still delivered exactly once. Dropping packets cannot be prevented by cryptography: it denies service but never causes a forged message to be accepted."),
  ...table("Active attacks and outcomes", tab++, ["Attack (MITM mode)", "Defence", "Result at destination"], [
    ["Flip 1 bit (tamper)", "HMAC", "IntegrityError, packet dropped"],
    ["Resend packet (replay)", "sequence no.", "ReplayError, 1 copy kept"],
    ["Forged packet (inject)", "HMAC", "IntegrityError"],
    ["Own keys (keyswap)", "RSA-PSS + pinned key", "HandshakeError"],
    ["Recorded session (resend)", "challenge N", "HandshakeError"],
    ["Truncate / garbage", "length + HMAC", "rejected, server keeps running"],
    ["Drop (drop)", "—", "message lost (denial of service)"],
  ], [1900, 1400, 1700]),

  H1("Testing"),
  P(`The test suite (pytest) has 47 cases. Unit tests (27) cover round-trips including a full 60 s message, ciphertext randomness, each tampered field, replay, truncation, wrong keys, forged and tampered handshakes, challenge binding, and the cryptanalysis functions. Integration tests (20) use real TCP sockets: two-node tests in both directions, and a three-node test (source, MITM, destination on localhost) that runs every attack mode of Table III in both directions. All 47 pass. Encrypting and authenticating a 60 s message takes ${tm.aes_hmac_encrypt_60s} ms and verifying and decrypting it ${tm.hmac_verify_aes_decrypt_60s} ms; the RSA handshake costs ${tm.rsa_handshake_create} ms to create and ${tm.rsa_handshake_verify_unwrap} ms to verify, which is negligible next to the network transfer.`),
  P("The final user acceptance test runs on three laptops on one hotspot with live one-minute voice messages, in both directions, through the MITM in each mode. Table IV records its results."),
  ...table("User acceptance test on three laptops", tab++, ["Scenario", "Expected", "Observed"], [
    ["L1 → L3, 60 s voice, pass", "plays at L3", "[fill in]"],
    ["L3 → L1, 60 s voice, pass", "plays at L1", "[fill in]"],
    ["Tamper / replay / inject", "blocked, logged", "[fill in]"],
    ["Key swap / session replay", "handshake rejected", "[fill in]"],
    ["Passive analysis report", "entropy ≈ 8, uniform", "[fill in]"],
  ], [2100, 1500, 1400]),

  H1("Limitations"),
  bullet("Metadata leaks: message size, timing and the endpoints' addresses remain visible; padding to fixed sizes and cover traffic would hide them."),
  bullet("Availability: the MITM can drop or delay traffic. Cryptography detects but cannot prevent this."),
  bullet("No forward secrecy: session keys are transported with RSA, so a later theft of a private key exposes recorded sessions. An ephemeral Diffie–Hellman exchange (ECDHE) would fix this."),
  bullet("Trust bootstrap: security depends on comparing key fingerprints out of band; skipping that step allows key substitution."),
  bullet("Messages are recorded and sent whole rather than streamed in real time."),

  H1("Conclusion and Future Work"),
  P("SecureVoice shows that three standard algorithms, layered in the right order, give a voice-messaging system confidentiality, integrity, authenticity and replay protection against an attacker who controls the network path. The MITM's passive analysis finds no exploitable structure in the ciphertext, brute force is infeasible by many orders of magnitude, and every active forgery is rejected before decryption. Future work: ECDHE key agreement for forward secrecy, AES-GCM as a single authenticated-encryption layer, real-time streaming over UDP in the style of SRTP [10], and the one-to-many broadcast setting described in the project brief."),

  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
    children: [t("Acknowledgment", { smallCaps: true })] }),
  P("The authors thank the CS 401 Computer Security instructors at MSA University for the project brief and network setup guidance."),

  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
    children: [t("References", { smallCaps: true })] }),
  ...[
    "M. Conti, N. Dragoni, and V. Lesyk, \"A survey of man in the middle attacks,\" IEEE Commun. Surveys Tuts., vol. 18, no. 3, pp. 2027–2051, 2016, doi: 10.1109/COMST.2016.2548426.",
    "A. A. Pekerti, A. Sasongko, and A. Indrayanto, \"Secure end-to-end voice communication: A comprehensive review of steganography, modem-based cryptography, and chaotic cryptography techniques,\" IEEE Access, vol. 12, pp. 75146–75168, 2024.",
    "P. Radmand and A. Talevski, \"Impact of encryption on QoS in VoIP,\" in Proc. IEEE 2nd Int. Conf. Privacy, Security, Risk and Trust (PASSAT), Minneapolis, MN, USA, 2010, pp. 721–726.",
    "B. Son, E. Nahm, and H. Kim, \"VoIP encryption module for securing privacy,\" Multimedia Tools Appl., vol. 63, no. 1, pp. 181–193, 2013.",
    "M. Bellare and C. Namprempre, \"Authenticated encryption: Relations among notions and analysis of the generic composition paradigm,\" in Proc. ASIACRYPT 2000, LNCS 1976. Berlin, Germany: Springer, 2000, pp. 531–545.",
    "H. Krawczyk, \"The order of encryption and authentication for protecting communications (or: How secure is SSL?),\" in Proc. CRYPTO 2001, LNCS 2139. Berlin, Germany: Springer, 2001, pp. 310–331.",
    "National Institute of Standards and Technology, \"Advanced Encryption Standard (AES),\" FIPS PUB 197, Nov. 2001.",
    "K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, \"PKCS #1: RSA cryptography specifications version 2.2,\" RFC 8017, IETF, Nov. 2016.",
    "H. Krawczyk, M. Bellare, and R. Canetti, \"HMAC: Keyed-hashing for message authentication,\" RFC 2104, IETF, Feb. 1997.",
    "M. Baugher, D. McGrew, M. Naslund, E. Carrara, and K. Norrman, \"The Secure Real-time Transport Protocol (SRTP),\" RFC 3711, IETF, Mar. 2004.",
    "S. Vaudenay, \"Security flaws induced by CBC padding—Applications to SSL, IPSEC, WTLS...,\" in Proc. EUROCRYPT 2002, LNCS 2332. Berlin, Germany: Springer, 2002, pp. 534–545.",
    "M. Dworkin, \"Recommendation for block cipher modes of operation: Methods and techniques,\" NIST SP 800-38A, Dec. 2001.",
  ].map((r, i) => new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 30, line: 200 },
    indent: { left: 360, hanging: 360 }, tabStops: [{ type: "left", position: 360 }],
    children: [t(`[${i + 1}]\t${r}`, { size: 16 })] })),
];

const margins = { top: 1080, bottom: 1440, left: 1022, right: 1022 };
const page = { size: { width: 12240, height: 15840 }, margin: margins };
const doc = new Document({
  creator: "Marwan Ismail", title: "SecureVoice IEEE paper",
  styles: { default: { document: { run: { font: FONT, size: 20 } } } },
  numbering: { config: [{ reference: "b", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•",
    alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 360, hanging: 200 } } } }] }] },
  sections: [
    { properties: { page }, children: front },
    { properties: { page, type: SectionType.CONTINUOUS, column: { count: 2, space: 360 } },
      footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
        children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 16 })] })] }) },
      children: body },
  ],
});
Packer.toBuffer(doc).then((b) => {
  fs.writeFileSync(path.join(D, "SecureVoice_IEEE_Paper.docx"), b);
  console.log("wrote docs/SecureVoice_IEEE_Paper.docx");
});
