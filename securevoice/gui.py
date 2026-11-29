"""SecureVoice desktop app (CustomTkinter): one window, two roles.

    python -m securevoice.gui            # opens the role picker
    python -m securevoice.gui --endpoint # Laptop 1 / Laptop 3
    python -m securevoice.gui --mitm     # Laptop 2

Packaged as SecureVoice.exe / SecureVoice.app / SecureVoice (see packaging/).
"""
from __future__ import annotations

import json
import queue
import shutil
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

if sys.platform.startswith("linux"):          # CustomTkinter installs its font into ~/.fonts
    try:
        (Path.home() / ".fonts").mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
import customtkinter as ctk  # noqa: E402
from PIL import Image

from . import audio, icons
from .crypto_layers import (fingerprint, generate_rsa_keypair, load_private_key,
                            load_public_key, save_private_key, save_public_key)
from .node import AES_ONLY, FULL, Node
from .paths import (captures_dir, data_dir, inbox_dir, keys_dir, open_folder,
                    settings_file)

APP = "SecureVoice"
SEC_FULL = "Full · 3 layers"
SEC_AES = "AES only · 1 layer"

# ------------------------------------------------------------------ palette (light, dark)
BG = ("#f4f6f9", "#0b0f14")
SIDE = ("#ffffff", "#0f141b")
CARD = ("#ffffff", "#131922")
FIELD = ("#f1f4f8", "#1a212b")
BORDER = ("#e2e8f0", "#222b36")
TEXT = ("#0f172a", "#e6edf3")
MUTED = ("#64748b", "#8b98a9")
ACCENT = ("#0d9488", "#2dd4bf")
ACCENT_HOVER = ("#0f766e", "#5eead4")
ON_ACCENT = ("#ffffff", "#04211e")
ACCENT_SOFT = ("#ccfbf1", "#0f2e2c")
OK, OK_BG = ("#15803d", "#4ade80"), ("#dcfce7", "#10261a")
BAD, BAD_BG = ("#dc2626", "#f87171"), ("#fee2e2", "#2b1417")
WARN, WARN_BG = ("#b45309", "#fbbf24"), ("#fef3c7", "#2a2010")
INFO_BG = ("#e0f2fe", "#0f2233")
REC = ("#e11d48", "#fb7185")
REC_HOVER = ("#be123c", "#f43f5e")
KIND = {"ok": (OK, OK_BG), "bad": (BAD, BAD_BG), "warn": (WARN, WARN_BG), "info": (MUTED, FIELD)}


def pick(family_options: list[str]) -> str:
    import tkinter.font as tkfont
    try:
        available = set(tkfont.families())
    except Exception:
        return family_options[-1]
    return next((f for f in family_options if f in available), family_options[-1])


class Fonts:
    def __init__(self):
        sans = pick(["Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Helvetica Neue",
                     "Inter", "Ubuntu", "DejaVu Sans"])
        mono = pick(["Cascadia Mono", "Consolas", "SF Mono", "Menlo", "DejaVu Sans Mono"])
        self.hero = ctk.CTkFont(sans, 30, "bold")
        self.h1 = ctk.CTkFont(sans, 20, "bold")
        self.h2 = ctk.CTkFont(sans, 15, "bold")
        self.body = ctk.CTkFont(sans, 13)
        self.small = ctk.CTkFont(sans, 12)
        self.tiny = ctk.CTkFont(sans, 11)
        self.label = ctk.CTkFont(sans, 11, "bold")
        self.stat = ctk.CTkFont(sans, 24, "bold")
        self.mono = ctk.CTkFont(mono, 12)
        self.mono_small = ctk.CTkFont(mono, 11)
        self.button = ctk.CTkFont(sans, 13, "bold")
        self.big_button = ctk.CTkFont(sans, 15, "bold")


# ------------------------------------------------------------------ settings
def load_settings() -> dict:
    try:
        return json.loads(settings_file().read_text())
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    try:
        settings_file().write_text(json.dumps({**load_settings(), **data}, indent=2))
    except OSError:
        pass


def short_fp(fp: str) -> str:
    """95-char fingerprint as 4 lines of 8 pairs, easy to read aloud."""
    parts = fp.split(":")
    return "\n".join(":".join(parts[i:i + 8]) for i in range(0, len(parts), 8))


# ------------------------------------------------------------------ small widgets
class Card(ctk.CTkFrame):
    def __init__(self, master, f: Fonts, title: str | None = None, hint: str | None = None, **kw):
        super().__init__(master, fg_color=CARD, corner_radius=14, border_width=1, border_color=BORDER, **kw)
        self.columnconfigure(0, weight=1)
        self.head = ctk.CTkFrame(self, fg_color="transparent")
        if title:
            self.head.grid(row=0, column=0, sticky="ew", padx=18, pady=(14, 4))
            self.head.columnconfigure(0, weight=1)
            ctk.CTkLabel(self.head, text=title, font=f.h2, text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="w")
            if hint:
                ctk.CTkLabel(self.head, text=hint, font=f.small, text_color=MUTED, anchor="w").grid(
                    row=1, column=0, sticky="w")
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.grid(row=1, column=0, sticky="nsew", padx=18, pady=(6, 16))
        self.rowconfigure(1, weight=1)


def badge(master, f: Fonts, text: str, kind: str = "info") -> ctk.CTkLabel:
    fg, bg = KIND[kind]
    return ctk.CTkLabel(master, text=f"  {text}  ", font=f.label, text_color=fg, fg_color=bg,
                        corner_radius=8, height=24)


def entry(master, f: Fonts, placeholder: str = "", value: str = "", width: int = 160) -> ctk.CTkEntry:
    e = ctk.CTkEntry(master, placeholder_text=placeholder, font=f.body, width=width, height=36,
                     fg_color=FIELD, border_color=BORDER, border_width=1, corner_radius=9, text_color=TEXT)
    if value:
        e.insert(0, value)
    return e


def button(master, f: Fonts, text: str, command, primary: bool = False, **kw) -> ctk.CTkButton:
    if primary:
        style = dict(fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color=ON_ACCENT)
    else:
        style = dict(fg_color=FIELD, hover_color=BORDER, text_color=TEXT, border_width=1, border_color=BORDER)
    style.update(kw)
    style.setdefault("height", 36)
    return ctk.CTkButton(master, text=text, command=command, font=f.button, corner_radius=9, **style)


def field_label(master, f: Fonts, text: str) -> ctk.CTkLabel:
    return ctk.CTkLabel(master, text=text.upper(), font=f.label, text_color=MUTED, anchor="w")


class Log(ctk.CTkTextbox):
    def __init__(self, master, f: Fonts, **kw):
        super().__init__(master, font=f.mono_small, fg_color=FIELD, text_color=TEXT, corner_radius=10,
                         border_width=0, wrap="word", activate_scrollbars=True, **kw)
        dark = ctk.get_appearance_mode() == "Dark"
        for tag, col in (("ok", OK), ("bad", BAD), ("warn", WARN), ("muted", MUTED)):
            self.tag_config(tag, foreground=col[1] if dark else col[0])
        self.configure(state="disabled")

    def recolor(self):
        dark = ctk.get_appearance_mode() == "Dark"
        for tag, col in (("ok", OK), ("bad", BAD), ("warn", WARN), ("muted", MUTED)):
            self.tag_config(tag, foreground=col[1] if dark else col[0])

    def add(self, line: str) -> None:
        low = line.lower()
        tag = ("bad" if any(w in low for w in ("rejected", "failed", "error", "cannot")) else
               "ok" if any(w in low for w in ("received", "sent ", "handshake ok", "looks random",
                                              "key found: no", "listening")) else
               "warn" if any(w in low for w in ("tamper", "replay", "inject", "keyswap", "drop:", "resend")) else
               "muted")
        stamp = "" if line.startswith("[") else time.strftime("[%H:%M:%S] ")
        self.configure(state="normal")
        self.insert("end", stamp + line + "\n", tag)
        self.see("end")
        self.configure(state="disabled")


# ------------------------------------------------------------------ shell (sidebar + main)
class View(ctk.CTkFrame):
    role_title = ""
    role_icon = "shield"

    def __init__(self, master, app: "App"):
        super().__init__(master, fg_color=BG, corner_radius=0)
        self.app, self.f = app, app.fonts
        self.q: queue.Queue = queue.Queue()
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        self.side = ctk.CTkFrame(self, fg_color=SIDE, corner_radius=0, width=290, border_width=0)
        self.side.grid(row=0, column=0, sticky="nsw")
        self.side.grid_propagate(False)
        self.side.columnconfigure(0, weight=1)
        self.main = ctk.CTkFrame(self, fg_color="transparent")
        self.main.grid(row=0, column=1, sticky="nsew", padx=22, pady=18)
        self.main.columnconfigure(0, weight=1)
        self._brand()
        self.after(120, self._drain)

    def _brand(self):
        top = ctk.CTkFrame(self.side, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 6))
        logo = ctk.CTkImage(icons.app_icon(96), size=(40, 40))
        ctk.CTkLabel(top, image=logo, text="").grid(row=0, column=0, rowspan=2, padx=(0, 12))
        ctk.CTkLabel(top, text=APP, font=self.f.h1, text_color=TEXT, anchor="w").grid(row=0, column=1, sticky="w")
        ctk.CTkLabel(top, text=self.role_title, font=self.f.small, text_color=MUTED, anchor="w").grid(
            row=1, column=1, sticky="w")
        self.status = ctk.CTkLabel(self.side, text="  ●  Not running  ", font=self.f.label, text_color=MUTED,
                                   fg_color=FIELD, corner_radius=8, height=28, anchor="w")
        self.status.grid(row=1, column=0, sticky="w", padx=20, pady=(10, 4))

        foot = ctk.CTkFrame(self.side, fg_color="transparent")
        foot.grid(row=99, column=0, sticky="sew", padx=20, pady=18)
        foot.columnconfigure((0, 1), weight=1)
        self.side.rowconfigure(98, weight=1)
        theme = ctk.CTkSegmentedButton(foot, values=["Light", "Dark"], font=self.f.small, height=30,
                                       command=self.app.set_theme, selected_color=ACCENT,
                                       selected_hover_color=ACCENT_HOVER, unselected_color=FIELD,
                                       unselected_hover_color=BORDER, fg_color=FIELD, text_color=TEXT)
        theme.set(ctk.get_appearance_mode())
        theme.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        button(foot, self.f, "Data folder", lambda: open_folder(data_dir()), height=32).grid(
            row=1, column=0, sticky="ew", padx=(0, 4))
        button(foot, self.f, "Switch role", self.app.show_picker, height=32).grid(row=1, column=1, sticky="ew", padx=(4, 0))

    def set_status(self, text: str, kind: str):
        fg, bg = KIND[kind]
        self.status.configure(text=f"  ●  {text}  ", text_color=fg, fg_color=bg)

    def side_section(self, row: int, title: str) -> ctk.CTkFrame:
        ctk.CTkLabel(self.side, text=title.upper(), font=self.f.label, text_color=MUTED, anchor="w").grid(
            row=row, column=0, sticky="w", padx=20, pady=(18, 6))
        box = ctk.CTkFrame(self.side, fg_color="transparent")
        box.grid(row=row + 1, column=0, sticky="ew", padx=20)
        box.columnconfigure(0, weight=1)
        return box

    def header(self, title: str, subtitle: str):
        h = ctk.CTkFrame(self.main, fg_color="transparent")
        h.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        ctk.CTkLabel(h, text=title, font=self.f.hero, text_color=TEXT, anchor="w").pack(anchor="w")
        ctk.CTkLabel(h, text=subtitle, font=self.f.body, text_color=MUTED, anchor="w").pack(anchor="w")

    def _drain(self):
        try:
            while True:
                self.handle(self.q.get_nowait())
        except queue.Empty:
            pass
        self.tick()
        self.after(120, self._drain)

    def handle(self, item):          # overridden
        pass

    def tick(self):                  # overridden
        pass

    def shutdown(self):              # overridden
        pass

    def recolor(self):
        for w in getattr(self, "logs", []):
            w.recolor()


# ------------------------------------------------------------------ endpoint view
class EndpointView(View):
    role_title = "Voice endpoint  ·  Laptop 1 / 3"

    def __init__(self, master, app):
        super().__init__(master, app)
        self.node = None
        self.received: dict[int, bytes] = {}
        self.inbox_rows: list[ctk.CTkFrame] = []
        self.rec_until = 0.0
        self.rec_total = 0
        cfg = load_settings()
        self._sidebar(cfg)
        self._main(cfg)
        self.logs = [self.log]
        self.log.add(f"data folder: {data_dir()}")

    # ---- layout
    def _sidebar(self, cfg):
        s = self.side_section(2, "Identity")
        field_label(s, self.f, "This laptop").grid(row=0, column=0, sticky="w")
        self.e_name = entry(s, self.f, "laptop1", cfg.get("name", ""))
        self.e_name.grid(row=1, column=0, sticky="ew", pady=(4, 8))
        row = ctk.CTkFrame(s, fg_color="transparent")
        row.grid(row=2, column=0, sticky="ew")
        row.columnconfigure((0, 1), weight=1)
        self.b_keys = button(row, self.f, "Generate keys", self._gen_keys, height=32)
        self.b_keys.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        button(row, self.f, "Export public", self._export_pub, height=32).grid(row=0, column=1, sticky="ew", padx=(4, 0))

        fp = self.side_section(4, "Fingerprints")
        field_label(fp, self.f, "Mine").grid(row=0, column=0, sticky="w")
        self.l_fp_me = ctk.CTkLabel(fp, text="—", font=self.f.mono_small, text_color=TEXT, justify="left",
                                    anchor="w", fg_color=FIELD, corner_radius=8)
        self.l_fp_me.grid(row=1, column=0, sticky="ew", pady=(4, 10), ipady=6, ipadx=8)
        field_label(fp, self.f, "Peer").grid(row=2, column=0, sticky="w")
        self.l_fp_peer = ctk.CTkLabel(fp, text="—", font=self.f.mono_small, text_color=TEXT, justify="left",
                                      anchor="w", fg_color=FIELD, corner_radius=8)
        self.l_fp_peer.grid(row=3, column=0, sticky="ew", pady=(4, 6), ipady=6, ipadx=8)
        ctk.CTkLabel(fp, text="Read both aloud with the other laptop.\nThey must match before you send.",
                     font=self.f.tiny, text_color=MUTED, justify="left", anchor="w").grid(row=4, column=0, sticky="w")
        self._show_my_fp()

    def _main(self, cfg):
        self.header("Secure voice messages", "RSA-2048 key transport  ·  AES-256-CBC  ·  HMAC-SHA256")

        sec = Card(self.main, self.f, "Security", "Both laptops must choose the same option")
        sec.grid(row=1, column=0, sticky="ew")
        sb0 = sec.body
        sb0.columnconfigure(1, weight=1)
        self.sec = ctk.CTkSegmentedButton(sb0, values=[SEC_FULL, SEC_AES], font=self.f.button, height=34,
                                          command=lambda _: self._on_mode(), selected_color=("#0d9488", "#0f766e"),
                                          selected_hover_color=ACCENT_HOVER, unselected_color=FIELD,
                                          unselected_hover_color=BORDER, fg_color=FIELD, text_color=TEXT)
        self.sec.set(SEC_AES if cfg.get("mode", FULL) == AES_ONLY else SEC_FULL)
        self.sec.grid(row=0, column=0, columnspan=2, sticky="w")
        self.pass_wrap = ctk.CTkFrame(sb0, fg_color="transparent")
        self.pass_wrap.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self.pass_wrap.columnconfigure(1, weight=1)
        field_label(self.pass_wrap, self.f, "Passphrase").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.e_pass = entry(self.pass_wrap, self.f, "same words on both laptops", cfg.get("passphrase", ""), width=280)
        self.e_pass.grid(row=0, column=1, sticky="ew")
        self.sec_note = ctk.CTkLabel(sb0, text="", font=self.f.small, text_color=MUTED, anchor="w",
                                     justify="left", wraplength=820)
        self.sec_note.grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))

        c = Card(self.main, self.f, "Connection")
        c.grid(row=2, column=0, sticky="ew", pady=(14, 0))
        b = c.body
        b.columnconfigure(0, weight=3)
        b.columnconfigure(1, weight=2)
        field_label(b, self.f, "Peer public key").grid(row=0, column=0, sticky="w")
        field_label(b, self.f, "Send to (IP)").grid(row=0, column=1, sticky="w", padx=(12, 0))
        field_label(b, self.f, "Port").grid(row=0, column=2, sticky="w", padx=(12, 0))
        field_label(b, self.f, "Listen").grid(row=0, column=3, sticky="w", padx=(12, 0))
        pk = ctk.CTkFrame(b, fg_color="transparent")
        pk.grid(row=1, column=0, sticky="ew", pady=(4, 0))
        pk.columnconfigure(0, weight=1)
        self.e_peer = entry(pk, self.f, "keys/laptop3_public.pem", cfg.get("peer_pub", ""))
        self.e_peer.grid(row=0, column=0, sticky="ew")
        self.b_import = button(pk, self.f, "Import…", self._import_peer, width=90)
        self.b_import.grid(row=0, column=1, padx=(8, 0))
        self.e_host = entry(b, self.f, "192.168.43.20", cfg.get("peer_host", ""))
        self.e_host.grid(row=1, column=1, sticky="ew", padx=(12, 0), pady=(4, 0))
        self.e_port = entry(b, self.f, "12347", str(cfg.get("peer_port", 12347)), width=84)
        self.e_port.grid(row=1, column=2, padx=(12, 0), pady=(4, 0))
        self.e_listen = entry(b, self.f, "12347", str(cfg.get("listen_port", 12347)), width=84)
        self.e_listen.grid(row=1, column=3, padx=(12, 0), pady=(4, 0))
        self.b_start = button(b, self.f, "Start listening", self._start, primary=True, width=150)
        self.b_start.grid(row=1, column=4, padx=(14, 0), pady=(4, 0))

        mid = ctk.CTkFrame(self.main, fg_color="transparent")
        mid.grid(row=3, column=0, sticky="nsew", pady=14)
        mid.columnconfigure(0, weight=2, uniform="m")
        mid.columnconfigure(1, weight=3, uniform="m")
        mid.rowconfigure(0, weight=1)
        self.main.rowconfigure(3, weight=1)

        send = Card(mid, self.f, "Send")
        send.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        sb = send.body
        sb.columnconfigure((0, 1), weight=1)
        field_label(sb, self.f, "Duration").grid(row=0, column=0, columnspan=2, sticky="w")
        self.dur = ctk.CTkSegmentedButton(sb, values=["10 s", "30 s", "60 s", "120 s"], font=self.f.small, height=32,
                                          selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
                                          unselected_color=FIELD, unselected_hover_color=BORDER, fg_color=FIELD,
                                          text_color=TEXT)
        self.dur.set(f"{cfg.get('seconds', 60)} s" if f"{cfg.get('seconds', 60)} s" in
                     ("10 s", "30 s", "60 s", "120 s") else "60 s")
        self.dur.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(4, 12))
        self.mic_img = ctk.CTkImage(light_image=icons.mic(64, "#ffffff"), dark_image=icons.mic(64, "#ffffff"),
                                    size=(22, 22))
        self.b_rec = ctk.CTkButton(sb, text="Record & send", image=self.mic_img, compound="left",
                                   command=self._record, font=self.f.big_button, height=46, corner_radius=23,
                                   fg_color=REC, hover_color=REC_HOVER, text_color="#ffffff", state="disabled")
        self.b_rec.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.rec_label = ctk.CTkLabel(sb, text="Start listening to enable sending", font=self.f.small,
                                      text_color=MUTED)
        self.rec_label.grid(row=3, column=0, columnspan=2, pady=(6, 2))
        self.rec_bar = ctk.CTkProgressBar(sb, height=6, corner_radius=3, progress_color=REC, fg_color=FIELD)
        self.rec_bar.set(0)
        self.rec_bar.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        self.b_file = button(sb, self.f, "Send WAV file", self._send_file, state="disabled")
        self.b_file.grid(row=5, column=0, sticky="ew", padx=(0, 4))
        self.b_tone = button(sb, self.f, "Test tone", self._send_tone, state="disabled")
        self.b_tone.grid(row=5, column=1, sticky="ew", padx=(4, 0))

        inbox = Card(mid, self.f, "Inbox", "Verified before it is decrypted")
        inbox.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        tools = ctk.CTkFrame(inbox.head, fg_color="transparent")
        tools.grid(row=0, column=1, rowspan=2, sticky="e")
        self.autoplay = ctk.CTkSwitch(tools, text="Auto-play", font=self.f.small, text_color=TEXT,
                                      progress_color=ACCENT, button_color=("#ffffff", "#e6edf3"))
        if cfg.get("autoplay", True):
            self.autoplay.select()
        self.autoplay.pack(side="left", padx=(0, 10))
        button(tools, self.f, "Open", lambda: open_folder(inbox_dir()), width=64, height=30).pack(side="left")
        self.list = ctk.CTkScrollableFrame(inbox.body, fg_color="transparent", corner_radius=0)
        self.list.pack(fill="both", expand=True)
        self.list.columnconfigure(0, weight=1)
        self.empty = ctk.CTkLabel(self.list, text="No messages yet", font=self.f.body, text_color=MUTED)
        self.empty.grid(row=0, column=0, pady=40)

        act = Card(self.main, self.f, "Activity")
        act.grid(row=4, column=0, sticky="ew")
        self.log = Log(act.body, self.f, height=96)
        self.log.pack(fill="both", expand=True)
        self._on_mode()

    # ---- security mode
    def _mode(self) -> str:
        return AES_ONLY if self.sec.get() == SEC_AES else FULL

    def _on_mode(self):
        aes = self._mode() == AES_ONLY
        for w in self.pass_wrap.winfo_children():
            try:
                w.configure(state="normal" if aes else "disabled")
            except Exception:
                pass
        if aes:
            self.sec_note.configure(text="One layer: AES-256-CBC only, key from the passphrase. "
                                         "No RSA, no HMAC — a tampered message is NOT detected (the demo contrast). "
                                         "Keys below are not used.")
        else:
            self.sec_note.configure(text="Three layers: RSA-2048 key exchange, AES-256-CBC, HMAC-SHA256. "
                                         "Every attack is detected and rejected.")

    # ---- keys
    def _laptop_name(self) -> str:
        return self.e_name.get().strip()

    def _show_my_fp(self):
        try:
            key = load_private_key(keys_dir() / f"{self._laptop_name()}_private.pem")
            self.l_fp_me.configure(text=short_fp(fingerprint(key.public_key())))
        except Exception:
            self.l_fp_me.configure(text="—")

    def _gen_keys(self):
        name = self._laptop_name()
        if not name:
            return messagebox.showwarning(APP, "Type a name for this laptop first (for example laptop1).")
        priv = keys_dir() / f"{name}_private.pem"
        if priv.exists() and not messagebox.askyesno(APP, f"Keys for '{name}' already exist.\nReplace them?"):
            return
        key = generate_rsa_keypair()
        save_private_key(key, priv)
        save_public_key(key.public_key(), keys_dir() / f"{name}_public.pem")
        save_settings({"name": name})
        self._show_my_fp()
        self.log.add(f"created keys for {name} in {keys_dir()}")
        self.log.add("use 'Export public' and give that file to the other laptop (never the private key)")

    def _export_pub(self):
        pub = keys_dir() / f"{self._laptop_name()}_public.pem"
        if not pub.exists():
            return messagebox.showwarning(APP, "Generate keys first.")
        dest = filedialog.asksaveasfilename(title="Save public key", initialfile=pub.name,
                                            defaultextension=".pem", filetypes=[("Public key", "*.pem")])
        if dest:
            shutil.copyfile(pub, dest)
            self.log.add(f"exported public key to {dest}")

    def _import_peer(self):
        p = filedialog.askopenfilename(title="Peer public key", filetypes=[("Public key", "*.pem")])
        if not p:
            return
        try:
            key = load_public_key(p)
        except Exception as exc:
            return messagebox.showerror(APP, f"That is not a valid public key:\n{exc}")
        dest = keys_dir() / Path(p).name
        if Path(p).resolve() != dest.resolve():
            shutil.copyfile(p, dest)
        self.e_peer.delete(0, "end")
        self.e_peer.insert(0, str(dest))
        self.l_fp_peer.configure(text=short_fp(fingerprint(key)))
        self.log.add(f"peer key imported: {dest.name}")

    def _peer_path(self) -> Path:
        p = Path(self.e_peer.get().strip())
        return p if p.is_absolute() or p.exists() else keys_dir() / p.name

    # ---- start
    def _start(self):
        mode = self._mode()
        passphrase = self.e_pass.get()
        me = peer = None
        try:
            listen, port = int(self.e_listen.get()), int(self.e_port.get())
            host = self.e_host.get().strip()
            if not host:
                raise ValueError("Enter the IP address to send to.")
            if mode == AES_ONLY:
                if not passphrase:
                    raise ValueError("Enter a passphrase for AES-only mode (the same on both laptops).")
                try:                                  # keys are optional in AES-only mode
                    me = load_private_key(keys_dir() / f"{self._laptop_name()}_private.pem")
                    peer = load_public_key(self._peer_path())
                except Exception:
                    me = peer = None
            else:
                me = load_private_key(keys_dir() / f"{self._laptop_name()}_private.pem")
                peer = load_public_key(self._peer_path())
        except FileNotFoundError as exc:
            return messagebox.showerror(APP, f"Key file not found:\n{exc.filename}\n\nGenerate keys for this laptop "
                                             "and import the peer's public key (not needed in AES-only mode).")
        except Exception as exc:
            return messagebox.showerror(APP, str(exc))
        try:
            self.node = Node(me, peer, listen_port=listen, inbox=inbox_dir(),
                             on_message=lambda p, d: self.q.put(("msg", p, d)),
                             on_event=lambda t: self.q.put(("event", t)),
                             mode=mode, passphrase=passphrase)
            self.node.start()
        except OSError as exc:
            self.node = None
            return messagebox.showerror(APP, f"Cannot listen on port {listen}:\n{exc}")
        save_settings({"name": self._laptop_name(), "peer_pub": str(self._peer_path()), "peer_host": host,
                       "peer_port": port, "listen_port": listen, "mode": mode, "passphrase": passphrase})
        if me is not None:
            self.l_fp_me.configure(text=short_fp(fingerprint(me.public_key())))
            self.l_fp_peer.configure(text=short_fp(fingerprint(peer)))
        label = "Listening (AES-only, 1 layer)" if mode == AES_ONLY else "Listening (3 layers)"
        self.set_status(f"{label} :{self.node.port}", "ok" if mode == FULL else "warn")
        self.log.add(f"listening on port {self.node.port}; sending to {host}:{port}; "
                     f"mode = {'AES-only (1 layer)' if mode == AES_ONLY else 'full (3 layers)'}")
        for w in (self.b_start, self.b_keys, self.b_import, self.e_name, self.e_peer, self.e_listen,
                  self.sec, self.e_pass):
            w.configure(state="disabled")
        self.b_start.configure(text="Listening")
        self._busy(False)

    # ---- sending
    def _busy(self, busy: bool):
        for w in (self.b_rec, self.b_file, self.b_tone):
            w.configure(state="disabled" if busy else "normal")
        if not busy:
            self.rec_label.configure(text="Ready", text_color=MUTED)
            self.rec_bar.set(0)

    def _send_async(self, make_data, label):
        try:
            host, port = self.e_host.get().strip(), int(self.e_port.get())
        except ValueError:
            return messagebox.showerror(APP, "Port must be a number.")
        self._busy(True)

        def work():
            try:
                data = make_data()
                self.q.put(("phase", "Encrypting and sending…"))
                self.q.put(("event", f"sending {label} ({len(data):,} bytes) to {host}:{port}"))
                self.node.send(host, port, data)
                self.q.put(("event", f"sent {label} to {host}:{port}"))
            except Exception as exc:
                self.q.put(("event", f"send failed: {exc}"))
            finally:
                self.q.put(("idle",))
        threading.Thread(target=work, daemon=True).start()

    def _record(self):
        secs = int(self.dur.get().split()[0])
        save_settings({"seconds": secs})
        self.rec_total, self.rec_until = secs, time.time() + secs
        self._send_async(lambda: audio.record_wav(secs), f"{secs} s recording")

    def _send_file(self):
        p = filedialog.askopenfilename(title="Voice message", filetypes=[("WAV audio", "*.wav")])
        if p:
            self._send_async(lambda: Path(p).read_bytes(), Path(p).name)

    def _send_tone(self):
        self._send_async(lambda: audio.make_test_wav(2.0), "2 s test tone")

    def tick(self):
        if self.rec_until:
            left = self.rec_until - time.time()
            if left > 0:
                self.rec_label.configure(text=f"Recording…  {int(left) // 60}:{int(left) % 60:02d} left",
                                         text_color=REC)
                self.rec_bar.set(1 - left / self.rec_total)
            else:
                self.rec_until = 0

    # ---- receiving
    def _row(self, kind: str, title: str, detail: str, data: bytes | None):
        self.empty.grid_forget()
        row = ctk.CTkFrame(self.list, fg_color=FIELD, corner_radius=10)
        row.columnconfigure(1, weight=1)
        badge(row, self.f, "Verified" if kind == "ok" else "Blocked", kind).grid(
            row=0, column=0, rowspan=2, padx=(10, 12), pady=10)
        ctk.CTkLabel(row, text=title, font=self.f.h2 if kind == "ok" else self.f.body, text_color=TEXT,
                     anchor="w").grid(row=0, column=1, sticky="w", pady=(8, 0))
        ctk.CTkLabel(row, text=detail, font=self.f.small, text_color=MUTED, anchor="w", justify="left",
                     wraplength=380).grid(row=1, column=1, sticky="w", pady=(0, 8))
        if data is not None:
            img = ctk.CTkImage(light_image=icons.play(48, "#0d9488"), dark_image=icons.play(48, "#2dd4bf"),
                               size=(14, 14))
            ctk.CTkButton(row, text="", image=img, width=36, height=36, corner_radius=18, fg_color=ACCENT_SOFT,
                          hover_color=BORDER, command=lambda d=data: self._play(d)).grid(
                row=0, column=2, rowspan=2, padx=10)
        for i, r in enumerate([row] + self.inbox_rows):
            r.grid(row=i, column=0, sticky="ew", pady=(0, 8))
        self.inbox_rows.insert(0, row)
        for old in self.inbox_rows[40:]:
            old.destroy()
        del self.inbox_rows[40:]

    def _play(self, data: bytes):
        def work():
            try:
                audio.play_wav(data)
            except Exception as exc:
                self.q.put(("event", f"playback failed: {exc}"))
        threading.Thread(target=work, daemon=True).start()

    def handle(self, item):
        kind = item[0]
        if kind == "event":
            text = item[1]
            self.log.add(text)
            if "REJECTED" in text:
                reason = text.split(": ", 1)[1] if ": " in text else text
                what = "Handshake rejected" if "handshake" in text.lower() else "Packet rejected"
                self._row("bad", what, f"{time.strftime('%H:%M:%S')}  ·  {reason}", None)
        elif kind == "msg":
            _, path, data = item
            try:
                length = f"{audio.wav_duration(data):.1f} s voice message"
            except Exception:
                length = f"{len(data):,} bytes"
            self._row("ok", length, f"{time.strftime('%H:%M:%S')}  ·  decrypted  ·  {Path(path).name}", data)
            if self.autoplay.get():
                self._play(data)
        elif kind == "phase":
            self.rec_until = 0
            self.rec_bar.set(1)
            self.rec_label.configure(text=item[1], text_color=ACCENT)
        elif kind == "idle":
            self.rec_until = 0
            self._busy(False)

    def shutdown(self):
        save_settings({"autoplay": bool(self.autoplay.get())})
        if self.node:
            self.node.stop()


# ------------------------------------------------------------------ MITM view
MODES = [("pass", "Pass", "passive", "Relay unchanged and capture everything for analysis"),
         ("tamper", "Tamper", "active", "Flip one bit inside the encrypted voice"),
         ("replay", "Replay", "active", "Deliver the packet, then send the same packet again"),
         ("inject", "Inject", "active", "Deliver the packet, then add a forged packet"),
         ("keyswap", "Key swap", "active", "Replace the handshake with the attacker's own RSA keys"),
         ("drop", "Drop", "active", "Swallow voice packets (denial of service)")]


class MitmView(View):
    role_title = "Man in the middle  ·  Laptop 2"

    def __init__(self, master, app):
        super().__init__(master, app)
        self.mitm = None
        self._seen = 0
        self.session_rows: list[ctk.CTkFrame] = []
        self.bf_running = False
        cfg = load_settings()
        self._sidebar(cfg)
        self._main()
        self.logs = [self.log]
        self.log.add(f"captures folder: {captures_dir()}")
        self.after(500, self._detect)                 # auto-detect the two laptops on open

    def _sidebar(self, cfg):
        s = self.side_section(2, "Devices on the hotspot")
        self.b_detect = button(s, self.f, "Detect devices", lambda: self._detect(), height=32)
        self.b_detect.grid(row=0, column=0, sticky="ew")
        self.detect_note = ctk.CTkLabel(s, text="Press Detect, or edit the IPs by hand.", font=self.f.tiny,
                                        text_color=MUTED, justify="left", anchor="w", wraplength=240)
        self.detect_note.grid(row=1, column=0, sticky="w", pady=(6, 2))
        self.entries = {}
        defaults = {"mitm_port": "12347", "mitm_back_port": "12348"}
        for i, (key, label) in enumerate((("mitm_l1", "Laptop 1 IP"), ("mitm_l3", "Laptop 3 IP"),
                                          ("mitm_port", "Port  L1 → L3"), ("mitm_back_port", "Port  L3 → L1"))):
            field_label(s, self.f, label).grid(row=2 + i * 2, column=0, sticky="w", pady=(8, 0))
            e = entry(s, self.f, "", str(cfg.get(key, defaults.get(key, ""))))
            e.grid(row=3 + i * 2, column=0, sticky="ew", pady=(4, 0))
            self.entries[key] = e
        self.b_start = button(s, self.f, "Start relay", self._start, primary=True)
        self.b_start.grid(row=11, column=0, sticky="ew", pady=(16, 0))
        ctk.CTkLabel(s, text="Both laptops send to THIS laptop's IP.\nThe two laptop IPs are detected for you.",
                     font=self.f.tiny, text_color=MUTED, justify="left").grid(row=12, column=0, sticky="w", pady=(8, 0))

    def _detect(self):
        if self.mitm:
            return
        self.b_detect.configure(state="disabled", text="Scanning…")
        self.detect_note.configure(text="Looking for the other two laptops on the hotspot…")

        def work():
            from .mitm import discover_lan_peers
            peers, info = discover_lan_peers()
            self.q.put(("detect", peers, info))
        threading.Thread(target=work, daemon=True).start()

    def _main(self):
        self.header("Attack console", "Relay the traffic between Laptop 1 and Laptop 3, then try to break it")

        mode = Card(self.main, self.f, "Attack mode", "Applies to the next connection")
        mode.grid(row=1, column=0, sticky="ew")
        self.seg = ctk.CTkSegmentedButton(mode.body, values=[m[1] for m in MODES], font=self.f.button, height=38,
                                          command=self._set_mode, selected_color=ACCENT,
                                          selected_hover_color=ACCENT_HOVER, unselected_color=FIELD,
                                          unselected_hover_color=BORDER, fg_color=FIELD, text_color=TEXT)
        self.seg.set("Pass")
        self.seg.pack(fill="x")
        line = ctk.CTkFrame(mode.body, fg_color="transparent")
        line.pack(fill="x", pady=(10, 0))
        self.mode_badge = badge(line, self.f, "passive", "ok")
        self.mode_badge.pack(side="left")
        self.mode_text = ctk.CTkLabel(line, text=MODES[0][3], font=self.f.body, text_color=MUTED)
        self.mode_text.pack(side="left", padx=10)

        ana = Card(self.main, self.f, "Cryptanalysis", "Passive attack on the traffic captured so far")
        ana.grid(row=2, column=0, sticky="ew", pady=14)
        ab = ana.body
        ab.columnconfigure(0, weight=3)
        ab.columnconfigure(1, weight=2)
        tiles = ctk.CTkFrame(ab, fg_color="transparent")
        tiles.grid(row=0, column=0, sticky="nsew")
        tiles.columnconfigure((0, 1, 2), weight=1, uniform="t")
        self.tiles = {}
        for i, (key, label) in enumerate((("entropy", "Entropy  bits/byte"), ("chi", "Chi-square  ·  limit 293"),
                                          ("blocks", "Repeated blocks"), ("length", "Leak: audio length"),
                                          ("rate", "Brute force  keys/s"), ("years", "Years for AES-256"))):
            t = ctk.CTkFrame(tiles, fg_color=FIELD, corner_radius=10)
            t.grid(row=i // 3, column=i % 3, sticky="nsew", padx=(0 if i % 3 == 0 else 5, 0 if i % 3 == 2 else 5),
                   pady=(0, 10))
            v = ctk.CTkLabel(t, text="—", font=self.f.stat, text_color=TEXT, anchor="w")
            v.pack(anchor="w", padx=14, pady=(10, 0))
            ctk.CTkLabel(t, text=label, font=self.f.tiny, text_color=MUTED, anchor="w").pack(anchor="w", padx=14, pady=(0, 10))
            self.tiles[key] = v
        actions = ctk.CTkFrame(tiles, fg_color="transparent")
        actions.grid(row=2, column=0, columnspan=3, sticky="ew")
        actions.columnconfigure((0, 1, 2, 3), weight=1)
        self.b_an = button(actions, self.f, "Analyze traffic", self._analyze, primary=True, state="disabled")
        self.b_an.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        self.b_bf = button(actions, self.f, "Brute force 10 s", self._brute, state="disabled")
        self.b_bf.grid(row=0, column=1, sticky="ew", padx=4)
        self.b_rs = button(actions, self.f, "Replay session", self._resend, state="disabled")
        self.b_rs.grid(row=0, column=2, sticky="ew", padx=4)
        button(actions, self.f, "Captures", lambda: open_folder(captures_dir())).grid(row=0, column=3, sticky="ew", padx=(4, 0))
        self.bf_bar = ctk.CTkProgressBar(tiles, height=4, progress_color=ACCENT, fg_color=FIELD)
        self.bf_bar.set(0)
        self.bf_bar.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        self.hist_box = ctk.CTkFrame(ab, fg_color=FIELD, corner_radius=10)
        self.hist_box.grid(row=0, column=1, sticky="nsew", padx=(14, 0))
        self.hist = ctk.CTkLabel(self.hist_box, text="Byte histogram of the captured\nciphertext appears here",
                                 font=self.f.small, text_color=MUTED)
        self.hist.pack(expand=True, fill="both", padx=8, pady=8)

        bottom = ctk.CTkFrame(self.main, fg_color="transparent")
        bottom.grid(row=3, column=0, sticky="nsew")
        self.main.rowconfigure(3, weight=1)
        bottom.columnconfigure((0, 1), weight=1, uniform="b")
        bottom.rowconfigure(0, weight=1)
        ses = Card(bottom, self.f, "Captured sessions")
        ses.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        self.list = ctk.CTkScrollableFrame(ses.body, fg_color="transparent", corner_radius=0)
        self.list.pack(fill="both", expand=True)
        self.list.columnconfigure(0, weight=1)
        self.empty = ctk.CTkLabel(self.list, text="Nothing captured yet", font=self.f.body, text_color=MUTED)
        self.empty.grid(row=0, column=0, pady=30)
        act = Card(bottom, self.f, "Activity")
        act.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        self.log = Log(act.body, self.f)
        self.log.pack(fill="both", expand=True)

    # ---- actions
    def _set_mode(self, label: str):
        key, _, kind, text = next(m for m in MODES if m[1] == label)
        fg, bg = KIND["ok" if kind == "passive" else "warn"]
        self.mode_badge.configure(text=f"  {kind}  ", text_color=fg, fg_color=bg)
        self.mode_text.configure(text=text)
        if self.mitm:
            self.mitm.mode = key
            self.log.add(f"mode = {key}")

    def _start(self):
        from .mitm import MITM, build_routes
        try:
            l1, l3 = self.entries["mitm_l1"].get().strip(), self.entries["mitm_l3"].get().strip()
            if not l1 or not l3:
                raise ValueError("Enter both IP addresses.")
            port, back = int(self.entries["mitm_port"].get()), int(self.entries["mitm_back_port"].get())
            mode = next(m[0] for m in MODES if m[1] == self.seg.get())
            self.mitm = MITM(build_routes(l1, l3, port, back), mode, capture_dir=captures_dir(),
                             on_event=lambda t: self.q.put(("log", t)), auto_peers=[l1, l3])
            self.mitm.start()
        except Exception as exc:
            self.mitm = None
            return messagebox.showerror(APP, str(exc))
        save_settings({"mitm_l1": l1, "mitm_l3": l3, "mitm_port": port, "mitm_back_port": back})
        self.set_status(f"Relaying :{port} and :{back}", "warn")
        self.b_start.configure(state="disabled", text="Relay running")
        for e in self.entries.values():
            e.configure(state="disabled")
        for b in (self.b_an, self.b_bf, self.b_rs):
            b.configure(state="normal")

    def _bg(self, fn, done=None):
        def work():
            try:
                fn()
            except Exception as exc:
                self.q.put(("log", f"error: {exc}"))
            finally:
                if done:
                    self.q.put((done,))
        threading.Thread(target=work, daemon=True).start()

    def _analyze(self):
        self._bg(self.mitm.analyze, "analysis")

    def _brute(self):
        if self.bf_running:
            return
        self.bf_running, self.bf_start = True, time.time()
        self.b_bf.configure(state="disabled", text="Searching…")
        self._bg(lambda: self.mitm.bruteforce(10.0), "brute")

    def _resend(self):
        self._bg(self.mitm.resend_last_session)

    # ---- updates
    def _show_analysis(self):
        a = self.mitm.last_analysis
        if not a:
            return
        self.tiles["entropy"].configure(text=f"{a.entropy:.4f}", text_color=ACCENT)
        self.tiles["chi"].configure(text=f"{a.chi_square:.0f}", text_color=OK if a.looks_uniform else WARN)
        self.tiles["blocks"].configure(text=str(a.repeated_blocks), text_color=OK if not a.repeated_blocks else BAD)
        self.tiles["length"].configure(text=f"{a.est_duration_s:.0f} s", text_color=WARN)
        if self.mitm.last_ciphertext:
            img = histogram_image(self.mitm.last_ciphertext, ctk.get_appearance_mode() == "Dark")
            if img is not None:
                w = 340
                self._hist_img = ctk.CTkImage(img, size=(w, int(w * img.height / img.width)))
                self.hist.configure(image=self._hist_img, text="")

    def _show_brute(self):
        self.bf_running = False
        self.b_bf.configure(state="normal", text="Brute force 10 s")
        self.bf_bar.set(1)
        r = self.mitm.last_bruteforce
        if r:
            self.tiles["rate"].configure(text=f"{r.rate:,.0f}", text_color=TEXT)
            m, e = f"{r.years_full_keyspace:.1e}".split("e")
            self.tiles["years"].configure(text=f"{m}e{int(e)}", text_color=ACCENT)

    def _add_session(self, s):
        self.empty.grid_forget()
        size = sum(len(m) for m in s.messages())
        action = next((a for a in reversed(s.actions) if not a.startswith("forwarded")), "handshake only")
        kind = "ok" if action.startswith("pass") else "warn" if size else "info"
        row = ctk.CTkFrame(self.list, fg_color=FIELD, corner_radius=10)
        row.columnconfigure(1, weight=1)
        badge(row, self.f, s.route, kind).grid(row=0, column=0, rowspan=2, padx=(10, 12), pady=10)
        ctk.CTkLabel(row, text=f"{size:,} bytes  ·  {time.strftime('%H:%M:%S', time.localtime(s.started))}",
                     font=self.f.h2, text_color=TEXT, anchor="w").grid(row=0, column=1, sticky="w", pady=(8, 0))
        ctk.CTkLabel(row, text=action, font=self.f.small, text_color=MUTED, anchor="w", justify="left",
                     wraplength=330).grid(row=1, column=1, sticky="w", pady=(0, 8))
        for i, r in enumerate([row] + self.session_rows):
            r.grid(row=i, column=0, sticky="ew", pady=(0, 8))
        self.session_rows.insert(0, row)
        for old in self.session_rows[40:]:
            old.destroy()
        del self.session_rows[40:]

    def handle(self, item):
        kind = item[0]
        if kind == "log":
            self.log.add(item[1])
        elif kind == "analysis":
            self._show_analysis()
        elif kind == "brute":
            self._show_brute()
        elif kind == "detect":
            self._show_detect(item[1], item[2])

    def _show_detect(self, peers, info):
        self.b_detect.configure(state="normal", text="Rescan")
        own, gw = info.get("own") or "?", info.get("gateway") or "?"
        for key, ip in zip(("mitm_l1", "mitm_l3"), peers):
            self.entries[key].delete(0, "end")
            self.entries[key].insert(0, ip)
        if len(peers) >= 2:
            self.detect_note.configure(text=f"This laptop: {own}\nFound the two laptops: {peers[0]}, {peers[1]}")
            self.log.add(f"detected peers {peers[0]} and {peers[1]} (gateway {gw})")
        elif len(peers) == 1:
            self.detect_note.configure(text=f"This laptop: {own}\nFound only {peers[0]} — start the other "
                                             "laptop and press Rescan.")
        else:
            self.detect_note.configure(text=f"This laptop: {own}\nNo other laptops found yet — make sure both "
                                             "are on the hotspot, then Rescan (or type the IPs).")

    def tick(self):
        if self.bf_running:
            self.bf_bar.set(min(1.0, (time.time() - self.bf_start) / 10.0))
        if self.mitm and len(self.mitm.sessions) > self._seen:
            for s in self.mitm.sessions[self._seen:]:
                self._add_session(s)
            self._seen = len(self.mitm.sessions)

    def shutdown(self):
        if self.mitm:
            self.mitm.stop()

    def recolor(self):
        super().recolor()
        if self.mitm and self.mitm.last_analysis:
            self._show_analysis()


def histogram_image(data: bytes, dark: bool) -> Image.Image | None:
    try:
        import io
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from .cryptanalysis import byte_histogram
    except ImportError:
        return None
    fg = "#8b98a9" if dark else "#64748b"
    fig, ax = plt.subplots(figsize=(3.6, 2.0), dpi=200)
    fig.patch.set_alpha(0)
    ax.set_facecolor("none")
    ax.bar(range(256), byte_histogram(data), width=1.0, color="#2dd4bf" if dark else "#0d9488", linewidth=0)
    ax.set_title("Captured ciphertext: byte values", fontsize=8, color=fg, loc="left")
    ax.tick_params(labelsize=6, colors=fg, length=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(fg)
    ax.set_xlim(-1, 256)
    ax.set_xticks([0, 64, 128, 192, 255])
    fig.tight_layout(pad=0.6)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", transparent=True)
    plt.close(fig)
    buf.seek(0)
    return Image.open(buf).convert("RGBA")


# ------------------------------------------------------------------ app + role picker
class App(ctk.CTk):
    def __init__(self, role: str | None = None):
        cfg = load_settings()
        ctk.set_appearance_mode(cfg.get("theme", "Dark"))
        super().__init__(fg_color=BG)
        self.title(APP)
        self._fit_to_screen()
        from PIL import ImageTk
        self._icon = ImageTk.PhotoImage(icons.app_icon(64))
        self.iconphoto(True, self._icon)
        self.fonts = Fonts()
        self.view: View | None = None
        self.picker: ctk.CTkFrame | None = None
        self.protocol("WM_DELETE_WINDOW", self._close)
        if role == "mitm":
            self.open_role(MitmView)
        elif role == "endpoint":
            self.open_role(EndpointView)
        else:
            self.show_picker()

    def _fit_to_screen(self):
        """Shrink the whole UI on small or high-DPI screens so nothing is cut off."""
        want_w, want_h = 1240, 800
        try:
            dpi = self._get_window_scaling()
        except Exception:
            dpi = 1.0
        avail_w = self.winfo_screenwidth() / dpi - 40
        avail_h = self.winfo_screenheight() / dpi - 90          # taskbar + title bar
        factor = min(1.0, avail_w / want_w, avail_h / want_h)
        if factor < 1.0:
            factor = max(0.65, factor)
            ctk.set_widget_scaling(factor)
            ctk.set_window_scaling(factor)
        self.geometry(f"{want_w}x{want_h}")
        self.minsize(int(1100 * min(factor, 1.0)), int(700 * min(factor, 1.0)))

    def set_theme(self, mode: str):
        ctk.set_appearance_mode(mode)
        save_settings({"theme": mode})
        if self.view:
            self.view.recolor()

    def _clear(self):
        if self.view:
            self.view.shutdown()
            self.view.destroy()
            self.view = None
        if self.picker:
            self.picker.destroy()
            self.picker = None

    def open_role(self, cls):
        self._clear()
        self.view = cls(self, self)
        self.view.pack(fill="both", expand=True)

    def show_picker(self):
        if self.view and not messagebox.askyesno(APP, "Close this view? Running connections will stop."):
            return
        self._clear()
        f = self.fonts
        self.picker = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.picker.pack(fill="both", expand=True)
        center = ctk.CTkFrame(self.picker, fg_color="transparent")
        center.place(relx=0.5, rely=0.47, anchor="center")
        logo = ctk.CTkImage(icons.app_icon(160), size=(72, 72))
        ctk.CTkLabel(center, image=logo, text="").pack()
        ctk.CTkLabel(center, text=APP, font=ctk.CTkFont(f.hero.cget("family"), 36, "bold"), text_color=TEXT).pack(pady=(14, 0))
        ctk.CTkLabel(center, text="Encrypted voice messages, and a man in the middle trying to break them",
                     font=f.body, text_color=MUTED).pack(pady=(4, 28))
        cards = ctk.CTkFrame(center, fg_color="transparent")
        cards.pack()
        self._role_card(cards, 0, icons.mic, "Voice endpoint", "Laptop 1 or Laptop 3",
                        "Generate keys, record and send encrypted\nvoice, and verify what arrives.",
                        lambda: self.open_role(EndpointView))
        self._role_card(cards, 1, icons.eye, "Man in the middle", "Laptop 2",
                        "Relay both directions, capture traffic,\nanalyze it and launch active attacks.",
                        lambda: self.open_role(MitmView))
        foot = ctk.CTkFrame(center, fg_color="transparent")
        foot.pack(pady=(26, 0))
        theme = ctk.CTkSegmentedButton(foot, values=["Light", "Dark"], font=f.small, height=30, width=160,
                                       command=self.set_theme, selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
                                       unselected_color=FIELD, unselected_hover_color=BORDER, fg_color=FIELD,
                                       text_color=TEXT)
        theme.set(ctk.get_appearance_mode())
        theme.pack(side="left")
        self.b_self = button(foot, f, "Run self-test", self._selftest, height=30, width=120)
        self.b_self.pack(side="left", padx=(10, 0))
        ctk.CTkLabel(foot, text=f"   Data folder:  {data_dir()}", font=f.small, text_color=MUTED).pack(side="left")

    def _selftest(self):
        """Runs the built-in 3-node test in the background and shows the result."""
        self.b_self.configure(state="disabled", text="Testing…")
        result: dict = {}

        def work():
            from .selftest import run
            result["ok"], result["lines"] = run()

        def poll():
            if "ok" not in result:
                return self.after(200, poll)
            if self.picker:
                self.b_self.configure(state="normal", text="Run self-test")
            text = "\n".join(result["lines"])
            (messagebox.showinfo if result["ok"] else messagebox.showerror)(
                APP, ("All checks passed.\n\n" if result["ok"] else "Some checks failed.\n\n") + text)
        threading.Thread(target=work, daemon=True).start()
        poll()

    def _role_card(self, master, col, icon_fn, title, sub, text, command):
        f = self.fonts
        card = ctk.CTkFrame(master, fg_color=CARD, corner_radius=18, border_width=1, border_color=BORDER,
                            width=340, height=270)
        card.grid(row=0, column=col, padx=12)
        card.grid_propagate(False)
        card.pack_propagate(False)
        img = ctk.CTkImage(light_image=icon_fn(96, "#0d9488"), dark_image=icon_fn(96, "#2dd4bf"), size=(30, 30))
        ctk.CTkLabel(card, image=img, text="", fg_color=ACCENT_SOFT, corner_radius=16, width=60, height=60).pack(
            anchor="w", padx=24, pady=(24, 14))
        ctk.CTkLabel(card, text=title, font=f.h1, text_color=TEXT, anchor="w").pack(anchor="w", padx=24)
        ctk.CTkLabel(card, text=sub, font=f.small, text_color=ACCENT, anchor="w").pack(anchor="w", padx=24, pady=(0, 8))
        ctk.CTkLabel(card, text=text, font=f.body, text_color=MUTED, anchor="w", justify="left").pack(anchor="w", padx=24)
        b = button(card, f, "Open  →", command, primary=True, width=110)
        b.pack(anchor="w", padx=24, pady=(14, 0))

        def hover(on):
            card.configure(border_color=ACCENT if on else BORDER)
        for w in [card] + list(card.winfo_children()):
            w.bind("<Enter>", lambda e: hover(True), add="+")
            w.bind("<Leave>", lambda e: hover(False), add="+")
            if w is not b:
                w.bind("<Button-1>", lambda e: command(), add="+")

    def _close(self):
        if self.view:
            self.view.shutdown()
        self.destroy()


def _png_bytes(img: Image.Image) -> bytes:
    import io
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def main() -> None:
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    if "--selftest" in sys.argv:
        from .selftest import main as selftest
        sys.exit(selftest())
    role = "mitm" if "--mitm" in sys.argv else "endpoint" if "--endpoint" in sys.argv else None
    App(role).mainloop()


if __name__ == "__main__":
    main()
