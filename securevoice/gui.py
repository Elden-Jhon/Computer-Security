"""Minimal desktop GUI (tkinter, no extra installs).

    python -m securevoice.gui            # Laptop 1 / Laptop 3 (endpoint)
    python -m securevoice.gui --mitm     # Laptop 2 (man in the middle)

Settings are remembered in securevoice_gui.json in the current folder.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font as tkfont, messagebox, ttk

from . import audio
from .crypto_layers import (fingerprint, generate_rsa_keypair, load_private_key,
                            load_public_key, save_private_key, save_public_key)

SETTINGS = Path("securevoice_gui.json")
KEYS = Path("keys")

# --------------------------------------------------------------- look & feel
BG, SURFACE, BORDER = "#ffffff", "#f6f7f9", "#d8dde3"
TEXT, MUTED = "#1f2328", "#6b7280"
ACCENT, ACCENT_DARK = "#1f5fbf", "#174a96"
OK, BAD, WARN = "#1a7f37", "#c62828", "#9a6700"


def _pick_font(root, *names):
    available = set(tkfont.families(root))
    return next((n for n in names if n in available), "TkDefaultFont")


def style_app(root: tk.Tk, title: str) -> dict:
    root.title(title)
    root.configure(bg=BG)
    family = _pick_font(root, "Segoe UI", "SF Pro Text", "Helvetica Neue", "Inter",
                        "Ubuntu", "DejaVu Sans")
    mono = _pick_font(root, "Cascadia Mono", "Consolas", "SF Mono", "Menlo",
                      "DejaVu Sans Mono")
    f = {"base": (family, 10), "small": (family, 9), "title": (family, 15, "bold"),
         "section": (family, 10, "bold"), "mono": (mono, 8)}
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".", background=BG, foreground=TEXT, font=f["base"], bordercolor=BORDER,
                lightcolor=BG, darkcolor=BG, focuscolor=ACCENT)
    s.configure("TFrame", background=BG)
    s.configure("Card.TFrame", background=BG, relief="solid", borderwidth=1)
    s.configure("TLabel", background=BG, foreground=TEXT)
    s.configure("Muted.TLabel", foreground=MUTED, font=f["small"])
    s.configure("Title.TLabel", font=f["title"])
    s.configure("Section.TLabel", font=f["section"], foreground=TEXT)
    s.configure("Mono.TLabel", font=f["mono"], foreground=MUTED)
    s.configure("TEntry", fieldbackground=BG, padding=5, bordercolor=BORDER,
                lightcolor=BORDER, darkcolor=BORDER)
    s.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])
    s.configure("TSpinbox", fieldbackground=BG, padding=4, arrowsize=12)
    s.configure("TButton", background=BG, foreground=TEXT, padding=(12, 5),
                bordercolor=BORDER, lightcolor=BG, darkcolor=BG, relief="solid", borderwidth=1)
    s.map("TButton", background=[("active", SURFACE), ("disabled", BG)],
          foreground=[("disabled", "#a8b0b9")], bordercolor=[("active", "#b9c0c8")])
    s.configure("Accent.TButton", background=ACCENT, foreground="#ffffff",
                bordercolor=ACCENT, lightcolor=ACCENT, darkcolor=ACCENT)
    s.map("Accent.TButton", background=[("active", ACCENT_DARK), ("disabled", "#9db7e0")],
          foreground=[("disabled", "#ffffff")], bordercolor=[("active", ACCENT_DARK)])
    s.configure("TCheckbutton", background=BG)
    s.layout("Mode.TRadiobutton", [("Button.border", {"sticky": "nswe", "border": "1", "children": [
        ("Radiobutton.padding", {"sticky": "nswe", "children": [
            ("Radiobutton.label", {"sticky": "nswe"})]})]})])
    s.configure("Mode.TRadiobutton", background=BG, padding=(12, 5), bordercolor=BORDER,
                lightcolor=BG, darkcolor=BG, relief="solid", borderwidth=1)
    s.map("Mode.TRadiobutton", background=[("selected", ACCENT), ("active", SURFACE)],
          foreground=[("selected", "#ffffff")], bordercolor=[("selected", ACCENT)],
          lightcolor=[("selected", ACCENT)], darkcolor=[("selected", ACCENT)])
    s.configure("Treeview", background=BG, fieldbackground=BG, rowheight=26,
                bordercolor=BORDER, font=f["base"])
    s.configure("Treeview.Heading", background=SURFACE, foreground=MUTED, font=f["small"],
                relief="flat", bordercolor=BORDER, padding=(6, 4))
    s.map("Treeview", background=[("selected", "#e3ecfa")], foreground=[("selected", TEXT)])
    s.configure("Status.TLabel", font=f["small"], padding=(8, 2), foreground=MUTED,
                background=SURFACE)
    return f


def load_settings() -> dict:
    try:
        return json.loads(SETTINGS.read_text())
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    try:
        SETTINGS.write_text(json.dumps({**load_settings(), **data}, indent=2))
    except OSError:
        pass


def open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("win"):
        os.startfile(path)                                  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])


class LogView(ttk.Frame):
    """Read-only activity log with colored lines."""
    def __init__(self, master, fonts, height=7):
        super().__init__(master)
        self.text = tk.Text(self, height=height, wrap="word", font=fonts["mono"], bg=SURFACE,
                            fg=TEXT, relief="flat", padx=10, pady=8, borderwidth=0,
                            highlightthickness=1, highlightbackground=BORDER)
        sb = ttk.Scrollbar(self, command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set, state="disabled")
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for tag, color in (("ok", OK), ("bad", BAD), ("warn", WARN), ("muted", MUTED)):
            self.text.tag_configure(tag, foreground=color)

    def add(self, line: str) -> None:
        low = line.lower()
        tag = ("bad" if any(w in low for w in ("rejected", "failed", "error", "cannot")) else
               "ok" if any(w in low for w in ("received", "sent", "handshake ok", "looks random", "key found: no")) else
               "warn" if any(w in low for w in ("tamper", "replay", "inject", "keyswap", "drop", "resend")) else
               "muted")
        stamp = "" if line.startswith("[") else time.strftime("[%H:%M:%S] ")
        self.text.configure(state="normal")
        self.text.insert("end", stamp + line + "\n", tag)
        self.text.see("end")
        self.text.configure(state="disabled")


def section(parent, title: str, hint: str = "") -> ttk.Frame:
    head = ttk.Frame(parent)
    head.pack(fill="x", pady=(16, 6))
    ttk.Label(head, text=title, style="Section.TLabel").pack(side="left")
    if hint:
        ttk.Label(head, text=hint, style="Muted.TLabel").pack(side="left", padx=10)
    body = ttk.Frame(parent)
    body.pack(fill="x")
    return body


def header(parent, title: str, subtitle: str) -> ttk.Label:
    top = ttk.Frame(parent)
    top.pack(fill="x")
    left = ttk.Frame(top)
    left.pack(side="left")
    ttk.Label(left, text=title, style="Title.TLabel").pack(anchor="w")
    ttk.Label(left, text=subtitle, style="Muted.TLabel").pack(anchor="w")
    status = ttk.Label(top, text="Not running", style="Status.TLabel")
    status.pack(side="right", anchor="n")
    ttk.Separator(parent).pack(fill="x", pady=(12, 0))
    return status


def field(grid, row, label, var, width=30, col=0):
    ttk.Label(grid, text=label, style="Muted.TLabel").grid(row=row, column=col, sticky="w",
                                                            padx=(0, 10), pady=4)
    e = ttk.Entry(grid, textvariable=var, width=width)
    e.grid(row=row, column=col + 1, sticky="we", pady=4)
    return e


# ------------------------------------------------------------------ endpoint
class EndpointApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.fonts = style_app(root, "SecureVoice")
        root.minsize(860, 820)
        self.q: queue.Queue = queue.Queue()
        self.node = None
        self.received: dict[str, bytes] = {}
        cfg = load_settings()
        self.v_name = tk.StringVar(value=cfg.get("name", "laptop1"))
        self.v_peer_pub = tk.StringVar(value=cfg.get("peer_pub", ""))
        self.v_host = tk.StringVar(value=cfg.get("peer_host", ""))
        self.v_port = tk.StringVar(value=str(cfg.get("peer_port", 12347)))
        self.v_listen = tk.StringVar(value=str(cfg.get("listen_port", 12347)))
        self.v_secs = tk.StringVar(value=str(cfg.get("seconds", 60)))
        self.v_autoplay = tk.BooleanVar(value=cfg.get("autoplay", True))
        self.v_fp = tk.StringVar(value="")
        self._build()
        self.root.after(100, self._drain)
        root.protocol("WM_DELETE_WINDOW", self._close)

    # ---------- layout
    def _build(self):
        page = ttk.Frame(self.root, padding=(24, 18, 24, 18))
        page.pack(fill="both", expand=True)
        self.status = header(page, "SecureVoice",
                             "RSA-2048  ·  AES-256-CBC  ·  HMAC-SHA256 encrypted voice messages")

        g = section(page, "Connection", "Your keys and the laptop you send to")
        g.columnconfigure(1, weight=1)
        g.columnconfigure(3, weight=0)
        field(g, 0, "This laptop", self.v_name)
        self.b_keys = ttk.Button(g, text="Generate keys", command=self._gen_keys)
        self.b_keys.grid(row=0, column=2, columnspan=2, sticky="we", padx=(10, 0))
        field(g, 1, "Peer public key", self.v_peer_pub)
        self.b_browse = ttk.Button(g, text="Browse…", command=self._browse)
        self.b_browse.grid(row=1, column=2, columnspan=2, sticky="we", padx=(10, 0))
        field(g, 2, "Send to (IP)", self.v_host)
        ports = ttk.Frame(g)
        ports.grid(row=2, column=2, columnspan=2, sticky="e", padx=(10, 0))
        ttk.Label(ports, text="port", style="Muted.TLabel").pack(side="left", padx=(0, 4))
        ttk.Entry(ports, textvariable=self.v_port, width=7).pack(side="left")
        ttk.Label(ports, text="listen", style="Muted.TLabel").pack(side="left", padx=(10, 4))
        ttk.Entry(ports, textvariable=self.v_listen, width=7).pack(side="left")
        self.b_start = ttk.Button(g, text="Start", style="Accent.TButton", command=self._start)
        self.b_start.grid(row=3, column=1, sticky="w", pady=(8, 0))
        self.v_fp_peer = tk.StringVar(value="")
        self.v_fp_note = tk.StringVar(value="")
        for r, (lab, var) in enumerate((("My fingerprint", self.v_fp), ("Peer fingerprint", self.v_fp_peer)), 4):
            ttk.Label(g, text=lab, style="Muted.TLabel").grid(row=r, column=0, sticky="w", pady=(6 if r == 4 else 0, 0))
            ttk.Label(g, textvariable=var, style="Mono.TLabel").grid(row=r, column=1, columnspan=3, sticky="w",
                                                                    pady=(6 if r == 4 else 0, 0))
        ttk.Label(g, textvariable=self.v_fp_note, style="Muted.TLabel").grid(row=6, column=1, columnspan=3, sticky="w")

        s = section(page, "Send", "Encrypted and signed before it leaves this laptop")
        ttk.Label(s, text="Duration (s)", style="Muted.TLabel").pack(side="left")
        ttk.Spinbox(s, from_=1, to=300, textvariable=self.v_secs, width=5).pack(side="left", padx=(6, 12))
        self.b_rec = ttk.Button(s, text="Record & send", style="Accent.TButton",
                                command=self._record, state="disabled")
        self.b_rec.pack(side="left")
        self.b_file = ttk.Button(s, text="Send WAV file…", command=self._send_file, state="disabled")
        self.b_file.pack(side="left", padx=8)
        self.b_tone = ttk.Button(s, text="Test tone", command=self._send_tone, state="disabled")
        self.b_tone.pack(side="left")
        self.l_rec = ttk.Label(s, text="", style="Muted.TLabel")
        self.l_rec.pack(side="left", padx=12)

        r = section(page, "Received", "Every message is verified before it is decrypted")
        cols = ("time", "length", "result")
        self.tree = ttk.Treeview(r, columns=cols, show="headings", height=4, selectmode="browse")
        for c, w, t in (("time", 90, "Time"), ("length", 90, "Length"), ("result", 400, "Result")):
            self.tree.heading(c, text=t, anchor="w")
            self.tree.column(c, width=w, anchor="w", stretch=(c == "result"))
        self.tree.tag_configure("bad", foreground=BAD)
        self.tree.tag_configure("ok", foreground=OK)
        self.tree.pack(fill="x")
        self.tree.bind("<Double-1>", lambda e: self._play())
        row = ttk.Frame(r)
        row.pack(fill="x", pady=(8, 0))
        ttk.Button(row, text="Play", command=self._play).pack(side="left")
        ttk.Button(row, text="Open inbox", command=lambda: open_folder(Path("inbox"))).pack(side="left", padx=8)
        ttk.Checkbutton(row, text="Play automatically", variable=self.v_autoplay).pack(side="right")

        a = section(page, "Activity")
        self.log = LogView(a, self.fonts)
        self.log.pack(fill="both", expand=True)

    # ---------- keys
    def _gen_keys(self):
        name = self.v_name.get().strip()
        if not name:
            return messagebox.showwarning("SecureVoice", "Enter a name for this laptop first.")
        priv = KEYS / f"{name}_private.pem"
        if priv.exists() and not messagebox.askyesno(
                "SecureVoice", f"{priv} already exists. Replace it with a new key pair?"):
            return
        KEYS.mkdir(exist_ok=True)
        key = generate_rsa_keypair()
        save_private_key(key, priv)
        save_public_key(key.public_key(), KEYS / f"{name}_public.pem")
        self.log.add(f"created {priv} and keys/{name}_public.pem")
        self.log.add(f"give keys/{name}_public.pem to the other laptop (never the private key)")
        self.v_fp.set(fingerprint(key.public_key()))

    def _browse(self):
        p = filedialog.askopenfilename(title="Peer public key", initialdir=KEYS,
                                       filetypes=[("Public key", "*_public.pem *.pem")])
        if p:
            self.v_peer_pub.set(os.path.relpath(p) if Path(p).is_relative_to(Path.cwd()) else p)

    # ---------- start
    def _start(self):
        from .node import Node
        try:
            me = load_private_key(KEYS / f"{self.v_name.get().strip()}_private.pem")
            peer = load_public_key(self.v_peer_pub.get().strip())
            listen = int(self.v_listen.get())
            int(self.v_port.get())
            if not self.v_host.get().strip():
                raise ValueError("enter the IP address to send to")
        except FileNotFoundError as exc:
            return messagebox.showerror("SecureVoice", f"Key file not found:\n{exc.filename}\n\n"
                                        "Generate keys for this laptop and choose the peer's public key.")
        except Exception as exc:
            return messagebox.showerror("SecureVoice", str(exc))
        try:
            self.node = Node(me, peer, listen_port=listen, inbox="inbox",
                             on_message=lambda p, d: self.q.put(("msg", p, d)),
                             on_event=lambda t: self.q.put(("event", t)))
            self.node.start()
        except OSError as exc:
            self.node = None
            return messagebox.showerror("SecureVoice", f"Cannot listen on port {listen}:\n{exc}")
        save_settings({"name": self.v_name.get().strip(), "peer_pub": self.v_peer_pub.get().strip(),
                       "peer_host": self.v_host.get().strip(), "peer_port": int(self.v_port.get()),
                       "listen_port": listen})
        self.v_fp.set(fingerprint(me.public_key()))
        self.v_fp_peer.set(fingerprint(peer))
        self.v_fp_note.set("Read both fingerprints aloud with the other laptop: they must match.")
        self.status.configure(text=f"Listening on :{self.node.port}", foreground=OK)
        for b in (self.b_start, self.b_keys, self.b_browse):
            b.configure(state="disabled")
        for b in (self.b_rec, self.b_file, self.b_tone):
            b.configure(state="normal")

    # ---------- sending
    def _send_async(self, make_data, label):
        host, port = self.v_host.get().strip(), int(self.v_port.get())

        def work():
            try:
                data = make_data()
                self.q.put(("event", f"sending {label} ({len(data):,} bytes) to {host}:{port} ..."))
                self.node.send(host, port, data)
                self.q.put(("event", f"sent {label} to {host}:{port}"))
            except Exception as exc:
                self.q.put(("event", f"send failed: {exc}"))
            finally:
                self.q.put(("idle",))
        for b in (self.b_rec, self.b_file, self.b_tone):
            b.configure(state="disabled")
        threading.Thread(target=work, daemon=True).start()

    def _record(self):
        try:
            secs = max(1, int(float(self.v_secs.get())))
        except ValueError:
            return messagebox.showerror("SecureVoice", "Duration must be a number of seconds.")
        save_settings({"seconds": secs})
        end = time.time() + secs

        def tick():
            left = int(end - time.time() + 0.99)
            if left > 0:
                self.l_rec.configure(text=f"Recording… {left} s left", foreground=BAD)
                self.root.after(250, tick)
            else:
                self.l_rec.configure(text="Encrypting and sending…", foreground=MUTED)
        tick()
        self._send_async(lambda: audio.record_wav(secs), f"{secs} s recording")

    def _send_file(self):
        p = filedialog.askopenfilename(title="Voice message", filetypes=[("WAV audio", "*.wav")])
        if p:
            self._send_async(lambda: Path(p).read_bytes(), Path(p).name)

    def _send_tone(self):
        self._send_async(lambda: audio.make_test_wav(2.0), "2 s test tone")

    # ---------- receiving
    def _play(self):
        sel = self.tree.selection()
        if sel and sel[0] in self.received:
            data = self.received[sel[0]]
            threading.Thread(target=self._play_bytes, args=(data,), daemon=True).start()

    def _play_bytes(self, data: bytes):
        try:
            audio.play_wav(data)
        except Exception as exc:
            self.q.put(("event", f"playback failed: {exc}"))

    def _drain(self):
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "event":
                    text = item[1]
                    self.log.add(text)
                    if "REJECTED" in text:
                        reason = text.split(": ", 1)[1] if ": " in text else text
                        self.tree.insert("", 0, values=(time.strftime("%H:%M:%S"), "—",
                                                        f"Blocked  ·  {reason}"), tags=("bad",))
                elif kind == "msg":
                    _, path, data = item
                    try:
                        length = f"{audio.wav_duration(data):.1f} s"
                    except Exception:
                        length = f"{len(data):,} B"
                    iid = self.tree.insert("", 0, values=(time.strftime("%H:%M:%S"), length,
                                                          f"Verified and decrypted  ·  {Path(path).name}"),
                                           tags=("ok",))
                    self.received[iid] = data
                    if self.v_autoplay.get():
                        threading.Thread(target=self._play_bytes, args=(data,), daemon=True).start()
                elif kind == "idle":
                    self.l_rec.configure(text="")
                    for b in (self.b_rec, self.b_file, self.b_tone):
                        b.configure(state="normal")
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _close(self):
        save_settings({"autoplay": self.v_autoplay.get()})
        if self.node:
            self.node.stop()
        self.root.destroy()


# ---------------------------------------------------------------------- MITM
MODE_HELP = {
    "pass": "Relay unchanged and capture everything (passive attack)",
    "tamper": "Flip one bit inside the encrypted voice",
    "replay": "Deliver the packet, then send the same packet again",
    "inject": "Deliver the packet, then add a forged packet",
    "keyswap": "Replace the handshake with the attacker's own keys",
    "drop": "Swallow voice packets (denial of service)",
}


class MitmApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.fonts = style_app(root, "SecureVoice · MITM")
        root.minsize(860, 780)
        self.q: queue.Queue = queue.Queue()
        self.mitm = None
        cfg = load_settings()
        self.v_l1 = tk.StringVar(value=cfg.get("mitm_l1", ""))
        self.v_l3 = tk.StringVar(value=cfg.get("mitm_l3", ""))
        self.v_port = tk.StringVar(value=str(cfg.get("mitm_port", 12347)))
        self.v_back = tk.StringVar(value=str(cfg.get("mitm_back_port", 12348)))
        self.v_mode = tk.StringVar(value="pass")
        self.v_help = tk.StringVar(value=MODE_HELP["pass"])
        self._seen = 0
        self._build()
        self.root.after(150, self._drain)
        root.protocol("WM_DELETE_WINDOW", self._close)

    def _build(self):
        page = ttk.Frame(self.root, padding=(24, 18, 24, 18))
        page.pack(fill="both", expand=True)
        self.status = header(page, "Man in the middle",
                             "Relays traffic between Laptop 1 and Laptop 3 and attacks it")

        g = section(page, "Relay", "Both laptops send to this laptop's IP")
        g.columnconfigure(1, weight=1)
        g.columnconfigure(3, weight=1)
        field(g, 0, "Laptop 1 IP", self.v_l1, 18)
        field(g, 0, "Laptop 3 IP", self.v_l3, 18, col=2).grid(padx=(0, 0))
        g.grid_slaves(row=0, column=2)[0].grid(padx=(16, 10))
        field(g, 1, "Port L1 → L3", self.v_port, 18)
        field(g, 1, "Port L3 → L1", self.v_back, 18, col=2)
        g.grid_slaves(row=1, column=2)[0].grid(padx=(16, 10))
        self.b_start = ttk.Button(g, text="Start relay", style="Accent.TButton", command=self._start)
        self.b_start.grid(row=2, column=1, sticky="w", pady=(8, 0))

        m = section(page, "Attack mode", "Applies to the next connection")
        bar = ttk.Frame(m)
        bar.pack(anchor="w")
        for key, label in (("pass", "Pass"), ("tamper", "Tamper"), ("replay", "Replay"),
                           ("inject", "Inject"), ("keyswap", "Key swap"), ("drop", "Drop")):
            ttk.Radiobutton(bar, text=label, value=key, variable=self.v_mode, style="Mode.TRadiobutton",
                            command=self._set_mode).pack(side="left", padx=(0, 4))
        ttk.Label(m, textvariable=self.v_help, style="Muted.TLabel").pack(anchor="w", pady=(6, 0))

        x = section(page, "Cryptanalysis", "Run on the traffic captured so far")
        self.b_an = ttk.Button(x, text="Analyze traffic", command=self._analyze, state="disabled")
        self.b_an.pack(side="left")
        self.b_bf = ttk.Button(x, text="Brute force (10 s)", command=self._brute, state="disabled")
        self.b_bf.pack(side="left", padx=8)
        self.b_rs = ttk.Button(x, text="Replay session", command=self._resend, state="disabled")
        self.b_rs.pack(side="left")
        ttk.Button(x, text="Open captures", command=lambda: open_folder(Path("captures"))).pack(side="right")

        t = section(page, "Captured sessions")
        cols = ("time", "route", "size", "action")
        self.tree = ttk.Treeview(t, columns=cols, show="headings", height=4)
        for c, w, h in (("time", 80, "Time"), ("route", 80, "Route"), ("size", 100, "Voice bytes"),
                        ("action", 420, "What the MITM did")):
            self.tree.heading(c, text=h, anchor="w")
            self.tree.column(c, width=w, anchor="w", stretch=(c == "action"))
        self.tree.pack(fill="x")

        a = section(page, "Activity")
        self.log = LogView(a, self.fonts)
        self.log.pack(fill="both", expand=True)

    def _set_mode(self):
        mode = self.v_mode.get()
        self.v_help.set(MODE_HELP[mode])
        if self.mitm:
            self.mitm.mode = mode
            self.log.add(f"mode = {mode}")

    def _start(self):
        from .mitm import MITM, build_routes
        try:
            l1, l3 = self.v_l1.get().strip(), self.v_l3.get().strip()
            if not l1 or not l3:
                raise ValueError("enter both IP addresses")
            port, back = int(self.v_port.get()), int(self.v_back.get())
            self.mitm = MITM(build_routes(l1, l3, port, back), self.v_mode.get(),
                             on_event=lambda t: self.q.put(t))
            self.mitm.start()
        except Exception as exc:
            self.mitm = None
            return messagebox.showerror("SecureVoice · MITM", str(exc))
        save_settings({"mitm_l1": l1, "mitm_l3": l3, "mitm_port": port, "mitm_back_port": back})
        self.status.configure(text=f"Relaying :{port} and :{back}", foreground=WARN)
        self.b_start.configure(state="disabled")
        for b in (self.b_an, self.b_bf, self.b_rs):
            b.configure(state="normal")

    def _bg(self, fn, *args):
        def work():
            try:
                for line in fn(*args) or []:
                    pass
            except Exception as exc:
                self.q.put(f"error: {exc}")
        threading.Thread(target=work, daemon=True).start()

    def _analyze(self):
        self._bg(self.mitm.analyze)

    def _brute(self):
        self._bg(self.mitm.bruteforce, 10.0)

    def _resend(self):
        self._bg(lambda: [self.mitm.resend_last_session()])

    def _drain(self):
        try:
            while True:
                self.log.add(self.q.get_nowait())
        except queue.Empty:
            pass
        if self.mitm and len(self.mitm.sessions) > self._seen:
            for s in self.mitm.sessions[self._seen:]:
                size = sum(len(m) for m in s.messages())
                action = next((a for a in reversed(s.actions) if not a.startswith("forwarded")),
                              "handshake only")
                self.tree.insert("", 0, values=(time.strftime("%H:%M:%S", time.localtime(s.started)),
                                                s.route, f"{size:,}", action))
            self._seen = len(self.mitm.sessions)
        self.root.after(150, self._drain)

    def _close(self):
        if self.mitm:
            self.mitm.stop()
        self.root.destroy()


def main() -> None:
    if sys.platform.startswith("win"):                 # crisp text on high-DPI screens
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    (MitmApp if "--mitm" in sys.argv else EndpointApp)(root)
    root.mainloop()


if __name__ == "__main__":
    main()
