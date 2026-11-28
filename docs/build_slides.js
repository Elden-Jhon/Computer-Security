// Builds docs/SecureVoice_Presentation.pptx (10 slides, 16:9).
//   node docs/build_slides.js     (reads docs/results.json and docs/figures)
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa6");
const { applyTheme } = require(process.env.PPTX_SKILL + "/scripts/apply_theme.js");

const D = __dirname;
const R = JSON.parse(fs.readFileSync(path.join(D, "results.json"), "utf8"));
const F = (f) => path.join(D, "figures", f);
const HEX = { navy: "0F1B2D", slate: "334155", muted: "64748B", line: "CBD5E1", tint: "F1F5F9",
  teal: "0D9488", coral: "DC5030", blue: "2A78D6", white: "FFFFFF" };
const THEME = { name: "SecureVoice", headFontFace: "Cambria", bodyFontFace: "Calibri",
  colors: { dk1: HEX.navy, lt1: HEX.white, dk2: HEX.slate, lt2: HEX.tint, accent1: HEX.teal,
    accent2: HEX.coral, accent3: HEX.blue, accent4: "E0A100", accent5: HEX.muted, accent6: "16803D",
    hlink: HEX.blue, folHlink: "6250D6" } };

async function icon(Comp, color) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(Comp, { color: "#" + color, size: 256 }));
  const buf = await sharp(Buffer.from(svg)).png().toBuffer();
  return "image/png;base64," + buf.toString("base64");
}
const sz = (file) => { const b = fs.readFileSync(file);
  return file.endsWith(".gif") ? { w: b.readUInt16LE(6), h: b.readUInt16LE(8) } : { w: b.readUInt32BE(16), h: b.readUInt32BE(20) }; };
const sci = (x) => { const [m, e] = x.toExponential(1).split("e"); return [m, Number(e)]; };

(async () => {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE";                       // 13.33 x 7.5 in
  pres.title = "SecureVoice"; pres.author = "Marwan Ismail";
  pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
  const C = pres.SchemeColor;

  pres.defineSlideMaster({ title: "TITLE_DARK", background: { color: C.text1 },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.8, y: 2.0, w: 8.2, h: 1.4,
        fontSize: 48, bold: true, color: C.background1, valign: "bottom", align: "left", margin: 0 }, text: "" } },
      { placeholder: { options: { name: "body", type: "body", x: 0.8, y: 3.5, w: 8.2, h: 1.0,
        fontSize: 20, color: "CADCFC", valign: "top", align: "left", margin: 0 }, text: "" } },
    ] });
  pres.defineSlideMaster({ title: "CONTENT", background: { color: C.background1 },
    margin: [0.5, 0.6, 0.6, 0.6],
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.35, w: 12.1, h: 0.85,
        fontSize: 30, bold: true, color: C.text1, valign: "middle", align: "left", margin: 0 }, text: "" } },
      { text: { text: "CS 401 Computer Security  ·  SecureVoice", options: { x: 0.6, y: 7.0, w: 6, h: 0.3,
        fontSize: 10, color: C.accent5, margin: 0 } } },
    ],
    slideNumber: { x: 12.2, y: 7.0, w: 0.5, h: 0.3, fontSize: 10, color: C.accent5, align: "right" } });

  const ic = {
    lock: await icon(fa.FaLock, HEX.white), key: await icon(fa.FaKey, HEX.white),
    shield: await icon(fa.FaShieldHalved, HEX.white), user: await icon(fa.FaUserSecret, HEX.white),
    wave: await icon(fa.FaWaveSquare, HEX.white), list: await icon(fa.FaListUl, HEX.white),
    check: await icon(fa.FaCircleCheck, HEX.white), lockBig: await icon(fa.FaLock, HEX.teal),
  };
  const circle = (s, x, y, img, fill, d = 0.6, name = "icon") => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: fill }, line: { color: fill }, objectName: name + " circle" });
    s.addImage({ data: img, x: x + d * 0.24, y: y + d * 0.24, w: d * 0.52, h: d * 0.52, altText: name, objectName: name });
  };
  const card = (s, x, y, w, h, name, fill = HEX.tint) => s.addShape(pres.shapes.ROUNDED_RECTANGLE,
    { x, y, w, h, rectRadius: 0.12, fill: { color: fill }, line: { color: fill }, objectName: name });
  const text = (s, t, o) => s.addText(t, { isTextBox: true, margin: 0, fontSize: 15, color: C.text2, valign: "top", ...o });
  const bullets = (items, o = {}, more = false) => items.map((t, i) => ({ text: t, options: { bullet: { indent: 16 }, breakLine: more || i < items.length - 1, paraSpaceAfter: 6, ...o } }));
  const img = (s, file, x, y, w, alt) => { const d = sz(file); s.addImage({ path: file, x, y, w, h: w * d.h / d.w, altText: alt, objectName: alt }); return w * d.h / d.w; };

  // 1 ---------------------------------------------------------------- title
  pres.addSection({ title: "Opening" });
  let s = pres.addSlide({ masterName: "TITLE_DARK", sectionTitle: "Opening" });
  s.addText("SecureVoice", { placeholder: "title" });
  s.addText("Three-layer cryptography for voice messages, and attacking it from the middle", { placeholder: "body" });
  text(s, [
    { text: "Marwan Ismail  ·  [Partner Name]", options: { bold: true, color: C.background1, fontSize: 18, breakLine: true } },
    { text: "Faculty of Computer Science, October University for Modern Sciences and Arts (MSA)", options: { color: "CADCFC", fontSize: 14, breakLine: true } },
    { text: "[email 1]@msa.edu.eg  ·  [email 2]@msa.edu.eg", options: { color: "CADCFC", fontSize: 14, breakLine: true } },
    { text: "CS 401 Computer Security  ·  Fall 2026", options: { color: "94A3B8", fontSize: 12 } },
  ], { x: 0.8, y: 5.0, w: 8.5, h: 1.6 });
  s.addShape(pres.shapes.OVAL, { x: 9.8, y: 2.0, w: 2.6, h: 2.6, fill: { color: "16283F" }, line: { color: HEX.teal, width: 2 }, objectName: "lock circle" });
  s.addImage({ data: ic.lockBig, x: 10.45, y: 2.65, w: 1.3, h: 1.3, altText: "lock", objectName: "lock icon" });
  s.addNotes("Introduce the team and the project: a voice-message system protected by three cryptographic layers, attacked by a third laptop acting as man in the middle.");

  // 2 ---------------------------------------------------------------- problem + contents
  pres.addSection({ title: "Problem and design" });
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Problem and design" });
  s.addText("Anyone on the network path can listen, change or fake a voice message", { placeholder: "title" });
  card(s, 0.6, 1.5, 6.6, 5.1, "problem card");
  circle(s, 0.95, 1.85, ic.user, HEX.coral, 0.6, "attacker icon");
  text(s, "Problem identification", { x: 1.75, y: 1.95, w: 5, h: 0.45, fontSize: 20, bold: true, color: C.text1 });
  text(s, bullets([
    "Voice travels over shared Wi-Fi and hotspots, where a man in the middle (MITM) sees every packet.",
    "Encryption alone hides content but does not stop modification, replay or forged keys.",
    "Goal: protect a one-minute voice message in both directions with three algorithms in sequential layers, then attack it from a third laptop.",
  ]), { x: 1.0, y: 2.75, w: 5.9, h: 3.6, fontSize: 16 });
  card(s, 7.5, 1.5, 5.2, 5.1, "contents card", HEX.white);
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 7.5, y: 1.5, w: 5.2, h: 5.1, rectRadius: 0.12, fill: { color: HEX.white }, line: { color: HEX.line, width: 1 }, objectName: "contents border" });
  circle(s, 7.85, 1.85, ic.list, HEX.navy, 0.6, "contents icon");
  text(s, "Contents", { x: 8.65, y: 1.95, w: 3.5, h: 0.45, fontSize: 20, bold: true, color: C.text1 });
  const toc = ["Three-layer model", "Mathematical model", "Architecture", "Passive attack", "Brute force", "Active attacks", "Tests and results", "Conclusion and future work"];
  text(s, toc.map((t, i) => ({ text: `${i + 1}   ${t}`, options: { breakLine: i < toc.length - 1, paraSpaceAfter: 6 } })),
    { x: 8.0, y: 2.75, w: 4.4, h: 3.6, fontSize: 16 });
  s.addNotes("The problem: a shared network lets an attacker read, change, replay or forge traffic. Encryption alone is not enough, which is why the design uses three layers with different jobs.");

  // 3 ---------------------------------------------------------------- three layers
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Problem and design" });
  s.addText("Three layers, and each one stops a different attack", { placeholder: "title" });
  const layers = [
    [ic.key, HEX.navy, "1  RSA-2048", "OAEP key transport + PSS signature", "Delivers fresh AES and HMAC keys for every connection and proves who sent them.", "Stops: key theft, key substitution, session replay"],
    [ic.lock, HEX.teal, "2  AES-256-CBC", "random 16-byte IV per packet", "Encrypts the voice so the attacker only sees random-looking bytes.", "Stops: eavesdropping, statistical and pattern analysis"],
    [ic.shield, HEX.coral, "3  HMAC-SHA256", "encrypt-then-MAC + sequence number", "Tags every packet; the tag is checked before anything is decrypted.", "Stops: tampering, injection, replay, truncation"],
  ];
  layers.forEach(([im, col, h, sub, body, stops], i) => {
    const x = 0.6 + i * 4.1;
    card(s, x, 1.55, 3.85, 5.05, `layer ${i + 1} card`);
    circle(s, x + 0.35, 1.9, im, col, 0.75, `layer ${i + 1} icon`);
    text(s, h, { x: x + 0.35, y: 2.85, w: 3.2, h: 0.5, fontSize: 22, bold: true, color: C.text1, fontFace: "Cambria" });
    text(s, sub, { x: x + 0.35, y: 3.35, w: 3.2, h: 0.4, fontSize: 13, italic: true, color: C.accent5 });
    text(s, body, { x: x + 0.35, y: 3.9, w: 3.2, h: 1.4, fontSize: 15 });
    text(s, stops, { x: x + 0.35, y: 5.45, w: 3.2, h: 0.9, fontSize: 14, bold: true, color: col });
  });
  s.addNotes("Layer 1 handles keys and identity, layer 2 secrecy, layer 3 integrity and freshness. Encrypt-then-MAC is the order proven secure by Bellare and Namprempre.");

  // 4 ---------------------------------------------------------------- math model
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Problem and design" });
  s.addText("Mathematical model: sign the keys, encrypt, then authenticate", { placeholder: "title" });
  const eq = [
    ["Receiver challenge", "N ← random(16 B)"],
    ["Key transport", "W = RSA-OAEP_pkB( Ke ∥ Km )"],
    ["Authentication", "S = RSA-PSS-Sign_skA( W ∥ N )"],
    ["Encryption", "C = AES-256-CBC_Ke( PKCS7(P), IV )"],
    ["Integrity", "T = HMAC-SHA256_Km( i ∥ IV ∥ C )"],
  ];
  eq.forEach(([lab, f], i) => {
    const y = 1.55 + i * 0.68;
    text(s, lab, { x: 0.6, y, w: 2.6, h: 0.5, fontSize: 15, color: C.accent5, valign: "middle" });
    text(s, f, { x: 3.2, y, w: 6.2, h: 0.5, fontSize: 20, color: C.text1, fontFace: "Cambria", italic: true, valign: "middle" });
  });
  card(s, 9.7, 1.55, 3.0, 3.3, "receiver rule card");
  text(s, [
    { text: "Receiver accepts only if", options: { bold: true, color: C.text1, breakLine: true, paraSpaceAfter: 8 } },
    ...bullets(["S verifies with the pinned key of A", "T matches (constant-time)", "i > last accepted number"], { fontSize: 14 }, true),
    { text: "Only then: decrypt C", options: { bold: true, color: HEX.teal, paraSpaceBefore: 8 } },
  ], { x: 9.95, y: 1.8, w: 2.6, h: 2.9, fontSize: 15 });
  img(s, F("packet_format.png"), 1.4, 5.05, 10.5, "Packet format: seq, IV, ciphertext, HMAC tag");
  s.addNotes("Walk through the equations. The signature covers the receiver's random challenge, so an old handshake cannot be replayed. The HMAC covers sequence number, IV and ciphertext.");

  // 5 ---------------------------------------------------------------- architecture
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Problem and design" });
  s.addText("Architecture: three laptops, with the attacker in the middle", { placeholder: "title" });
  img(s, F("architecture.png"), 0.6, 1.5, 8.3, "Three-laptop architecture and protocol");
  card(s, 9.25, 1.5, 3.45, 5.1, "network notes card");
  text(s, [
    { text: "Network setup", options: { bold: true, color: C.text1, fontSize: 18, breakLine: true, paraSpaceAfter: 10 } },
    ...bullets([
      "TCP sockets, port 12347; MITM relays 12348 back",
      "Each laptop listens and sends in separate threads: full duplex",
      "Every connection: own challenge, own session keys",
      "Python 3 app shipped as one .exe: no installs on the laptops",
    ], { fontSize: 14 }),
  ], { x: 9.5, y: 1.75, w: 3.0, h: 4.7, fontSize: 14 });
  s.addNotes("Both endpoints send to the MITM laptop. It forwards port 12347 to Laptop 3 and port 12348 to Laptop 1, so it sees and can attack both directions.");

  // 6 ---------------------------------------------------------------- passive
  pres.addSection({ title: "Cryptanalysis" });
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Cryptanalysis" });
  s.addText("Passive attack: the captured voice is indistinguishable from noise", { placeholder: "title" });
  img(s, F("byte_histograms.png"), 0.6, 1.5, 8.2, "Byte histograms of plaintext voice and ciphertext");
  const st = R.statistics.ciphertext;
  [[st.entropy_bits_per_byte.toFixed(4), "bits/byte entropy (max 8)"], [String(st.chi_square), "chi-square, below 293.25 = uniform"], [String(st.repeated_16B_blocks), "repeated 16-byte blocks"]]
    .forEach(([n, l], i) => {
      const y = 1.5 + i * 1.3;
      card(s, 9.2, y, 3.5, 1.1, `stat ${i + 1}`);
      text(s, n, { x: 9.45, y: y + 0.1, w: 3.1, h: 0.55, fontSize: 30, bold: true, color: C.accent1, fontFace: "Cambria" });
      text(s, l, { x: 9.45, y: y + 0.66, w: 3.1, h: 0.35, fontSize: 13, color: C.accent5 });
    });
  text(s, [
    { text: "What still leaks: ", options: { bold: true, color: C.accent2 } },
    { text: "the size (1,920,104 bytes ≈ 60 s of audio), the timing and the IP addresses. Encryption hides content, not metadata." },
  ], { x: 0.6, y: 5.6, w: 12.1, h: 0.8, fontSize: 16 });
  s.addNotes("Statistical attack: the plaintext histogram has clear peaks, the ciphertext is flat. Pattern attack: no repeated blocks thanks to CBC with random IVs. Traffic analysis still reveals the length.");

  // 7 ---------------------------------------------------------------- brute force
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Cryptanalysis" });
  s.addText("Brute force works on tiny keys and fails completely at 256 bits", { placeholder: "title" });
  const bf = R.bruteforce;
  s.addChart(pres.charts.LINE, [{ name: "Mean search time (s)",
    labels: bf.reduced_keyspace.map((b) => `${b.unknown_bits}`),
    values: bf.reduced_keyspace.map((b) => b.mean_seconds) }], {
    x: 0.6, y: 1.5, w: 7.9, h: 5.0, chartColors: [HEX.teal], lineSize: 2, lineDataSymbol: "circle", lineDataSymbolSize: 8,
    showTitle: true, title: "Known-plaintext search: seconds vs. unknown key bits", titleFontSize: 14, titleColor: HEX.navy, titleFontFace: "+mn-lt",
    showLegend: false, showValue: false, valAxisLogScaleBase: 10,
    catAxisTitle: "unknown key bits", showCatAxisTitle: true, valAxisTitle: "seconds (log scale)", showValAxisTitle: true,
    catAxisLabelColor: HEX.muted, valAxisLabelColor: HEX.muted, catAxisTitleColor: HEX.muted, valAxisTitleColor: HEX.muted,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", catAxisLabelFontSize: 12, valAxisLabelFontSize: 12,
    valGridLine: { color: "E2E8F0", size: 0.5 }, catGridLine: { style: "none" },
  });
  const [m256, e256] = sci(bf["years_avg_2^256"]);
  card(s, 8.9, 1.5, 3.8, 2.3, "rate card");
  text(s, bf.keys_per_second.toLocaleString("en-US"), { x: 9.15, y: 1.7, w: 3.3, h: 0.8, fontSize: 40, bold: true, color: C.text1, fontFace: "Cambria" });
  text(s, "keys tested per second, using the known \"RIFF....WAVE\" header", { x: 9.15, y: 2.6, w: 3.3, h: 1.0, fontSize: 14, color: C.accent5 });
  card(s, 8.9, 4.1, 3.8, 2.4, "years card", HEX.navy);
  text(s, [{ text: `${m256} × 10` }, { text: String(e256), options: { superscript: true } }],
    { x: 9.15, y: 4.3, w: 3.3, h: 0.9, fontSize: 40, bold: true, color: C.background1, fontFace: "Cambria" });
  text(s, "years to search half of the 2²⁵⁶ AES keys at that speed", { x: 9.15, y: 5.3, w: 3.3, h: 1.0, fontSize: 14, color: "CADCFC" });
  s.addNotes("We gave the attacker all but k bits of the key. Each extra bit doubles the time: 20 bits takes about 2.5 seconds. For the full 256-bit key the expected time is around 10^64 years.");

  // 8 ---------------------------------------------------------------- active attacks
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Cryptanalysis" });
  s.addText("Active attacks: every forgery is rejected before decryption", { placeholder: "title" });
  const gifH = img(s, F("tamper_demo.gif"), 0.6, 2.3, 6.0, "Animation: tampered packet rejected by HMAC");
  text(s, "Live demo animation: a relayed packet is accepted, a packet with 1 flipped bit is rejected.", { x: 0.6, y: 2.3 + gifH + 0.15, w: 6.0, h: 0.6, fontSize: 12, italic: true, color: C.accent5 });
  const head = (t) => ({ text: t, options: { bold: true, color: HEX.white, fill: { color: HEX.navy }, fontSize: 14 } });
  const rows = [["Flip 1 bit", "HMAC", "IntegrityError"], ["Replay packet", "sequence no.", "ReplayError"], ["Inject forged packet", "HMAC", "IntegrityError"],
    ["Swap in MITM's keys", "RSA-PSS + pinned key", "HandshakeError"], ["Replay whole session", "challenge N", "HandshakeError"], ["Drop packets", "none possible", "message lost (DoS)"]];
  s.addTable([[head("Attack"), head("Stopped by"), head("Destination says")],
    ...rows.map((r, i) => r.map((c, j) => ({ text: c, options: { fontSize: 14, color: j === 2 ? (i === 5 ? HEX.coral : HEX.teal) : HEX.slate, bold: j === 2,
      fill: { color: i % 2 ? HEX.white : HEX.tint } } })))],
  { x: 6.95, y: 1.6, w: 5.75, colW: [2.1, 1.85, 1.8], rowH: 0.55, border: { type: "none" }, margin: 0.08, valign: "middle", objectName: "attacks table" });
  s.addNotes("Show the MITM GUI switching modes. Tamper, replay and inject are caught by layer 3; key swap and session replay by layer 1. Dropping packets is a denial of service that no cipher can prevent.");

  // 9 ---------------------------------------------------------------- tests
  pres.addSection({ title: "Results" });
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Results" });
  s.addText("Testing: 47 automated tests pass, plus the 3-laptop acceptance test", { placeholder: "title" });
  s.addChart(pres.charts.BAR, [{ name: "Test cases", labels: ["Crypto unit", "Cryptanalysis unit", "2-node network", "3-node MITM"], values: [18, 9, 9, 11] }], {
    x: 0.6, y: 1.5, w: 6.4, h: 4.9, barDir: "bar", chartColors: [HEX.teal], showLegend: false,
    showTitle: true, title: "Test cases by suite (all passing)", titleFontSize: 14, titleColor: HEX.navy, titleFontFace: "+mn-lt",
    showValue: true, dataLabelPosition: "outEnd", dataLabelColor: HEX.slate, dataLabelFontSize: 13, dataLabelFontFace: "+mn-lt",
    catAxisLabelColor: HEX.muted, valAxisHidden: true, catAxisLabelFontSize: 13, catAxisLabelFontFace: "+mn-lt", catAxisOrientation: "maxMin",
    valGridLine: { style: "none" }, catGridLine: { style: "none" }, barGapWidthPct: 60,
  });
  const tm = R.timing_ms;
  [["27 + 20", "unit + integration tests"], [`${tm.aes_hmac_encrypt_60s} ms`, "to encrypt + tag 60 s of voice"], [`${tm.rsa_handshake_create} ms`, "RSA handshake per connection"]]
    .forEach(([n, l], i) => {
      const x = 7.4 + (i % 2) * 2.7, y = 1.5 + Math.floor(i / 2) * 1.45;
      card(s, x, y, 2.5, 1.25, `test stat ${i + 1}`);
      text(s, n, { x: x + 0.2, y: y + 0.12, w: 2.2, h: 0.55, fontSize: 24, bold: true, color: C.accent1, fontFace: "Cambria" });
      text(s, l, { x: x + 0.2, y: y + 0.7, w: 2.2, h: 0.5, fontSize: 12, color: C.accent5 });
    });
  card(s, 7.4, 4.45, 5.3, 1.95, "uat card", HEX.white);
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 7.4, y: 4.45, w: 5.3, h: 1.95, rectRadius: 0.12, fill: { color: HEX.white }, line: { color: HEX.line, width: 1 }, objectName: "uat border" });
  circle(s, 7.65, 4.7, ic.check, HEX.navy, 0.5, "uat icon");
  text(s, [
    { text: "User acceptance test (3 laptops)", options: { bold: true, color: C.text1, breakLine: true, paraSpaceAfter: 4 } },
    { text: "60 s voice in both directions through the MITM, every attack mode: [add live results]" },
  ], { x: 8.35, y: 4.7, w: 4.15, h: 1.55, fontSize: 14 });
  s.addNotes("Unit tests cover each layer and each tampered field. Integration tests run real sockets, including a three-node source-MITM-destination test of every attack mode. Fill in the live result from the demo.");

  // 10 --------------------------------------------------------------- conclusion
  s = pres.addSlide({ masterName: "TITLE_DARK", sectionTitle: "Results" });
  text(s, "Conclusion and future work", { x: 0.6, y: 0.45, w: 12, h: 0.8, fontSize: 36, bold: true, color: C.background1, fontFace: "Cambria" });
  text(s, [
    { text: "Conclusion", options: { bold: true, color: "5EEAD4", fontSize: 18, breakLine: true, paraSpaceAfter: 6 } },
    ...bullets(["Three layers give secrecy, integrity, authenticity and replay protection", "Passive analysis finds no structure; brute force is infeasible", "Every active forgery is rejected; only metadata and availability are exposed"], { color: "E2E8F0", fontSize: 15 }, true),
    { text: "Future work", options: { bold: true, color: "5EEAD4", fontSize: 18, breakLine: true, paraSpaceAfter: 6, paraSpaceBefore: 14 } },
    ...bullets(["ECDHE keys for forward secrecy", "AES-GCM authenticated encryption", "Real-time streaming (SRTP-style, UDP)", "One-to-many broadcast"], { color: "E2E8F0", fontSize: 15 }),
  ], { x: 0.6, y: 1.5, w: 6.2, h: 5.0 });
  text(s, [
    { text: "References", options: { bold: true, color: "5EEAD4", fontSize: 16, breakLine: true, paraSpaceAfter: 6 } },
    ...["[1] Conti, Dragoni, Lesyk, A survey of MITM attacks, IEEE Commun. Surveys Tuts., 2016",
      "[2] Pekerti et al., Secure end-to-end voice communication review, IEEE Access, 2024",
      "[3] Radmand, Talevski, Impact of encryption on QoS in VoIP, IEEE PASSAT, 2010",
      "[4] Son, Nahm, Kim, VoIP encryption module (AES + RSA), Multimedia Tools Appl., 2013",
      "[5] Bellare, Namprempre, Authenticated encryption, ASIACRYPT 2000",
      "[6] FIPS 197 (AES); RFC 8017 (RSA); RFC 2104 (HMAC); RFC 3711 (SRTP)"]
      .map((r, i, a) => ({ text: r, options: { color: "CBD5E1", fontSize: 11, breakLine: i < a.length - 1, paraSpaceAfter: 5 } })),
  ], { x: 7.2, y: 1.5, w: 5.5, h: 3.9 });
  text(s, [{ text: "Acknowledgment: ", options: { bold: true, color: "5EEAD4" } }, { text: "thanks to the CS 401 instructors at MSA University. Questions?", options: { color: "E2E8F0" } }],
    { x: 7.2, y: 5.7, w: 5.5, h: 0.8, fontSize: 13 });
  s.addNotes("Summarise, mention limitations (metadata, denial of service, no forward secrecy) and future work, thank the instructors and take questions.");

  const out = path.join(D, "SecureVoice_Presentation.pptx");
  await pres.writeFile({ fileName: out });
  await applyTheme(out, THEME);
  console.log("wrote", out);
})();
