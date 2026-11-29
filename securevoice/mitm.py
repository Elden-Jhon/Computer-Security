"""Man-in-the-Middle laptop (Laptop 2): relay + passive and active attacks.

The MITM sits between the two endpoints and relays every frame, in both directions:

    Laptop 1 --(port 12347)--> MITM --> Laptop 3:12347      route "L1->L3"
    Laptop 3 --(port 12348)--> MITM --> Laptop 1:12347      route "L3->L1"

    python -m securevoice.mitm --laptop1 192.168.1.10 --laptop3 192.168.1.30

Attack modes (switch at any time, apply to both routes):
    pass      forward unchanged; capture everything          (passive attack)
    tamper    flip one bit inside the encrypted voice         (active: modification)
    replay    forward the packet, then send it a second time  (active: replay)
    inject    forward the packet, then add a forged packet    (active: injection)
    keyswap   replace the handshake with the MITM's own keys  (active: key substitution)
    drop      swallow voice packets                           (active: denial of service)

Other commands:
    analyze [n]       statistics + pattern attack on captured traffic (last n sessions)
    bruteforce [sec]  known-plaintext AES-256 key search on the last captured message
    resend            replay the last recorded session on a NEW connection
    status            show mode and captured sessions
    q                 quit
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import cryptanalysis as ca
from .crypto_layers import create_handshake, generate_rsa_keypair
from .protocol import (AES_HELLO, CHALLENGE, HANDSHAKE, MESSAGE, ConnectionClosed,
                       ProtocolError, read_frame, write_frame)

MODES = ("pass", "tamper", "replay", "inject", "keyswap", "drop")
FRAME_NAMES = {CHALLENGE: "CHALLENGE", HANDSHAKE: "HANDSHAKE", MESSAGE: "MESSAGE",
               AES_HELLO: "AES_HELLO"}


@dataclass
class Route:
    name: str
    listen_port: int
    target_host: str
    target_port: int
    port: int = 0                 # actual bound port (useful when listen_port = 0)


@dataclass
class Frame:
    direction: str                # "client->server" or "server->client"
    ftype: int
    payload: bytes
    t: float


@dataclass
class Session:
    route: str
    client: str
    started: float = field(default_factory=time.time)
    frames: list[Frame] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    path: Path | None = None

    def first(self, ftype: int) -> bytes | None:
        return next((f.payload for f in self.frames if f.ftype == ftype), None)

    def messages(self) -> list[bytes]:
        return [f.payload for f in self.frames
                if f.ftype == MESSAGE and f.direction == "client->server"]


class MITM:
    def __init__(self, routes: list[Route], mode: str = "pass",
                 bind_host: str = "0.0.0.0", capture_dir: str | Path = "captures",
                 on_event: Callable[[str], None] | None = None,
                 auto_peers: list[str] | None = None):
        self.routes = routes
        # When auto_peers holds the two laptops' IPs, every connection is forwarded
        # to whichever peer is NOT the source - so the MITM needs no fixed targets.
        self.auto_peers = list(auto_peers) if auto_peers else None
        self._bind_host = bind_host
        self._capture_dir = Path(capture_dir)
        self._on_event = on_event or (lambda text: print(text, flush=True))
        self._mode = "pass"
        self.mode = mode
        self._stop = threading.Event()
        self._socks: list[socket.socket] = []
        self._lock = threading.Lock()
        self.sessions: list[Session] = []
        self._evil_key = generate_rsa_keypair()        # the attacker's own RSA key
        self.last_analysis: ca.Analysis | None = None    # for the GUI
        self.last_ciphertext: bytes = b""
        self.last_bruteforce: ca.BruteForceResult | None = None

    # ------------------------------------------------------------ control
    @property
    def mode(self) -> str:
        return self._mode

    @mode.setter
    def mode(self, value: str) -> None:
        if value not in MODES:
            raise ValueError(f"unknown mode {value!r}; choose from {', '.join(MODES)}")
        self._mode = value

    def log(self, text: str) -> None:
        self._on_event(f"[{time.strftime('%H:%M:%S')}] {text}")

    def start(self) -> None:
        self._capture_dir.mkdir(parents=True, exist_ok=True)
        for r in self.routes:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if os.name != "nt":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self._bind_host, r.listen_port))
            s.listen(5)
            s.settimeout(0.5)
            r.port = s.getsockname()[1]
            self._socks.append(s)
            threading.Thread(target=self._accept_loop, args=(s, r), daemon=True).start()
            self.log(f"route {r.name}: listening on port {r.port} -> "
                     f"{r.target_host}:{r.target_port}")
        self.log(f"mode = {self.mode}")

    def stop(self) -> None:
        self._stop.set()
        for s in self._socks:
            s.close()

    # ------------------------------------------------------------ relay
    def _accept_loop(self, lsock: socket.socket, route: Route) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = lsock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._relay, args=(conn, addr, route), daemon=True).start()

    def _target_for(self, source_ip: str) -> str | None:
        """Auto mode: forward to whichever known peer is not the source."""
        if not self.auto_peers:
            return None
        others = [p for p in self.auto_peers if p != source_ip]
        return others[0] if others else None

    def _relay(self, conn: socket.socket, addr, route: Route) -> None:
        sess = Session(route.name, f"{addr[0]}:{addr[1]}")
        mode = self.mode                                  # one mode per session
        target_host = self._target_for(addr[0]) or route.target_host
        self.log(f"{route.name}: connection from {sess.client} (mode {mode}) -> {target_host}")
        try:
            up = socket.create_connection((target_host, route.target_port), timeout=10)
        except OSError as exc:
            self.log(f"{route.name}: cannot reach {target_host}:{route.target_port}: {exc}")
            conn.close()
            return
        conn.settimeout(120)
        up.settimeout(120)

        def downstream():                                 # server -> client (challenge)
            try:
                while True:
                    ftype, payload = read_frame(up)
                    sess.frames.append(Frame("server->client", ftype, payload, time.time()))
                    write_frame(conn, ftype, payload)
            except (ConnectionClosed, ProtocolError, OSError):
                pass

        t = threading.Thread(target=downstream, daemon=True)
        t.start()
        try:
            while True:
                try:
                    ftype, payload = read_frame(conn)
                except ConnectionClosed:
                    break
                sess.frames.append(Frame("client->server", ftype, payload, time.time()))
                self._forward(up, ftype, payload, mode, sess)
        except (ProtocolError, OSError) as exc:
            self.log(f"{route.name}: relay stopped: {exc}")
        finally:
            try:
                up.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            t.join(timeout=3)
            up.close()
            conn.close()
            self._finish(sess)

    def _forward(self, up: socket.socket, ftype: int, payload: bytes, mode: str,
                 sess: Session) -> None:
        name = FRAME_NAMES.get(ftype, str(ftype))
        if ftype == HANDSHAKE and mode == "keyswap":
            challenge = sess.first(CHALLENGE) or b""
            _, forged = create_handshake(self._evil_key, self._evil_key.public_key(), challenge)
            write_frame(up, HANDSHAKE, forged)
            self._act(sess, "keyswap: replaced the handshake with MITM-signed session keys")
            return
        if ftype != MESSAGE:
            write_frame(up, ftype, payload)
            self._act(sess, f"forwarded {name} ({len(payload)} B)", quiet=True)
            return

        pkt = ca.parse_packet(payload)
        info = f"MESSAGE seq={pkt.seq} ({len(payload):,} B, ~{ca.estimated_duration(len(pkt.ciphertext)):.0f} s audio)"
        if mode == "drop":
            self._act(sess, f"drop: swallowed {info}")
        elif mode == "tamper":
            bad = bytearray(payload)
            pos = min(len(bad) - 33, 8 + 16 + 100)        # inside the ciphertext
            bad[pos] ^= 0x01
            write_frame(up, MESSAGE, bytes(bad))
            self._act(sess, f"tamper: flipped 1 bit at byte {pos} of {info}")
        elif mode == "replay":
            write_frame(up, MESSAGE, payload)
            write_frame(up, MESSAGE, payload)
            self._act(sess, f"replay: forwarded {info} and sent it AGAIN")
        elif mode == "inject":
            write_frame(up, MESSAGE, payload)
            forged = (struct.pack(">Q", pkt.seq + 1) + os.urandom(16)
                      + os.urandom(len(pkt.ciphertext)) + os.urandom(32))
            write_frame(up, MESSAGE, forged)
            self._act(sess, f"inject: forwarded {info} + a forged packet seq={pkt.seq + 1}")
        else:
            write_frame(up, MESSAGE, payload)
            self._act(sess, f"pass: captured and forwarded {info}")

    def _act(self, sess: Session, text: str, quiet: bool = False) -> None:
        sess.actions.append(text)
        if not quiet:
            self.log(f"{sess.route}: {text}")

    def _finish(self, sess: Session) -> None:
        if not sess.frames:
            return
        stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(sess.started))
        with self._lock:
            self.sessions.append(sess)
            n = len(self.sessions)
        folder = self._capture_dir / f"{stamp}_{n:03d}_{sess.route.replace('>', '').replace('-', '_')}"
        folder.mkdir(parents=True, exist_ok=True)
        for i, f in enumerate(sess.frames, 1):
            side = "c2s" if f.direction == "client->server" else "s2c"
            (folder / f"{i:02d}_{side}_{FRAME_NAMES.get(f.ftype, f.ftype)}.bin").write_bytes(f.payload)
        (folder / "session.json").write_text(json.dumps({
            "route": sess.route, "client": sess.client, "started": sess.started,
            "frames": [{"dir": f.direction, "type": FRAME_NAMES.get(f.ftype, f.ftype),
                        "bytes": len(f.payload), "t": f.t} for f in sess.frames],
            "actions": sess.actions}, indent=2))
        sess.path = folder
        self.log(f"{sess.route}: session saved to {folder}")

    # ------------------------------------------------------------ attacks on demand
    def last_session(self, with_message: bool = True) -> Session | None:
        for s in reversed(self.sessions):
            if s.first(HANDSHAKE) and (s.messages() or not with_message):
                return s
        return None

    def resend_last_session(self) -> str:
        """Session replay: open a NEW connection and replay a recorded handshake + packets."""
        s = self.last_session()
        if not s:
            return "nothing recorded yet"
        route = next(r for r in self.routes if r.name == s.route)
        target_host = self._target_for(s.client.split(":")[0]) or route.target_host
        with socket.create_connection((target_host, route.target_port), timeout=10) as c:
            c.settimeout(10)
            _, fresh = read_frame(c)
            old = s.first(CHALLENGE) or b""
            if s.first(HANDSHAKE) is not None:               # full mode: replay the signed handshake
                write_frame(c, HANDSHAKE, s.first(HANDSHAKE))
            elif s.first(AES_HELLO) is not None:             # AES-only mode: replay the salt
                write_frame(c, AES_HELLO, s.first(AES_HELLO))
            for m in s.messages():
                write_frame(c, MESSAGE, m)
            time.sleep(0.3)
        outcome = ("destination should reject it (challenge changed)"
                   if s.first(HANDSHAKE) is not None else
                   "no challenge/signature in 1-layer mode, so this replay is accepted")
        msg = (f"resend: replayed recorded session from {s.client} to "
               f"{target_host}:{route.target_port} (old challenge {old.hex()[:8]}..., "
               f"new challenge {fresh.hex()[:8]}...) - {outcome}")
        self.log(msg)
        return msg

    def analyze(self, last_n: int = 0, save_dir: Path | None = None) -> list[str]:
        sessions = [s for s in self.sessions if s.messages()]
        if last_n:
            sessions = sessions[-last_n:]
        packets = [m for s in sessions for m in s.messages()]
        if not packets:
            return ["no voice packets captured yet"]
        result = ca.analyze_packets(packets)
        self.last_analysis = result
        handshakes = [s.first(HANDSHAKE) for s in sessions if s.first(HANDSHAKE)]
        lines = ["== Passive attack report =="] + result.lines() + [
            f"RSA handshakes seen      : {len(handshakes)} x {len(handshakes[0]) if handshakes else 0} B "
            "(session keys are RSA-OAEP wrapped; private key never on the wire)",
            "conclusion: ciphertext is statistically indistinguishable from random; "
            "only size/timing metadata leaks."]
        out = save_dir or (sessions[-1].path or self._capture_dir)
        ct = ca.parse_packet(packets[-1]).ciphertext
        self.last_ciphertext = ct
        (Path(out) / "ciphertext_as_audio.wav").write_bytes(ca.ciphertext_as_wav(ct))
        if ca.save_histogram(None, ct, Path(out) / "ciphertext_histogram.png"):
            lines.append(f"saved histogram + ciphertext_as_audio.wav in {out}")
        (Path(out) / "analysis.txt").write_text("\n".join(lines) + "\n")
        for line in lines:
            self.log(line)
        return lines

    def bruteforce(self, seconds: float = 10.0, on_progress=None) -> list[str]:
        s = self.last_session()
        if not s:
            return ["no voice packets captured yet"]
        pkt = ca.parse_packet(s.messages()[-1])
        self.log(f"bruteforce: trying random AES-256 keys for {seconds:.0f} s "
                 "(test: first block must decrypt to 'RIFF....WAVE')")
        r = ca.bruteforce_aes256(pkt.iv, pkt.ciphertext, seconds, on_progress)
        self.last_bruteforce = r
        lines = [f"bruteforce: {r.tried:,} keys in {r.seconds:.1f} s = {r.rate:,.0f} keys/s",
                 f"bruteforce: key found: {'YES' if r.found_key else 'no'}",
                 f"bruteforce: expected time for 2^256 keys at this speed: {r.years_full_keyspace:.2e} years"]
        for line in lines:
            self.log(line)
        return lines


# ---------------------------------------------------------------- command line
# ---------------------------------------------------------------- auto IP discovery
# On the mobile hotspot the three laptops (and the phone) are the only devices.
# This finds the OTHER two laptops so the MITM operator does not type their IPs.
# It uses ARP, not ping: a host answers ARP at layer 2 even when its firewall
# drops ping, which Windows laptops do by default.  Nothing here intercepts or
# spoofs traffic - the endpoints still connect to the MITM by their own config.
_IP_RE = r"(\d{1,3}(?:\.\d{1,3}){3})"
_MAC_RE = r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}"


def _run(cmd: list[str]) -> str:
    kwargs: dict = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000          # CREATE_NO_WINDOW: no console flash
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=6, **kwargs).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def own_ip() -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))                    # no packet is sent; just picks the interface
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None
    finally:
        s.close()


def default_gateway() -> str | None:
    """The hotspot/phone's IP, so we can leave it out of the laptop list."""
    if os.name == "nt":
        gws = re.findall(r"Default Gateway[ .]*: ?" + _IP_RE, _run(["ipconfig"]))
        return gws[-1] if gws else None
    out = (_run(["ip", "route", "show", "default"]) or _run(["route", "-n", "get", "default"])
           or _run(["netstat", "-rn"]))
    m = re.search(r"(?:via|gateway:)\s+" + _IP_RE, out) or re.search(r"^default\s+" + _IP_RE, out, re.M)
    return m.group(1) if m else None


def _poke(ip: str) -> None:
    try:                                              # a tiny UDP datagram forces ARP resolution
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.sendto(b"\x00", (ip, 9))
        s.close()
    except OSError:
        pass


def _arp_table() -> dict[str, str]:
    out = _run(["arp", "-a"]) or _run(["ip", "neigh"])
    table: dict[str, str] = {}
    for line in out.splitlines():
        if "incomplete" in line.lower() or "failed" in line.lower():
            continue
        ipm, macm = re.search(_IP_RE, line), re.search(_MAC_RE, line)
        if ipm and macm:
            mac = macm.group(0).lower()
            if not mac.startswith(("ff", "01:00:5e", "01-00-5e", "33:33", "33-33")):
                table[ipm.group(1)] = mac
    return table


def discover_lan_peers() -> tuple[list[str], dict]:
    """Return ([other laptop IPs], info).  info has own/gateway for display."""
    me, gw = own_ip(), default_gateway()
    info = {"own": me, "gateway": gw}
    if not me:
        return [], info
    try:
        net = ipaddress.ip_network(me + "/24", strict=False)
    except ValueError:
        return [], info
    hosts = {str(h) for h in net.hosts()}
    with ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(_poke, sorted(hosts)))
    time.sleep(0.4)
    table = _arp_table()
    peers = sorted((ip for ip in table if ip in hosts and ip != me and ip != gw),
                   key=lambda ip: tuple(int(o) for o in ip.split(".")))
    info["seen"] = sorted(table)
    return peers, info


def build_routes(laptop1: str, laptop3: str, port: int = 12347, back_port: int = 12348,
                 endpoint_port: int = 12347) -> list[Route]:
    return [Route("L1->L3", port, laptop3, endpoint_port),
            Route("L3->L1", back_port, laptop1, endpoint_port)]


def main() -> None:
    ap = argparse.ArgumentParser(prog="securevoice.mitm", description=__doc__.split("\n\n")[0])
    ap.add_argument("--auto", action="store_true",
                    help="auto-detect the two laptops on the hotspot (instead of --laptop1/--laptop3)")
    ap.add_argument("--laptop1", help="IP of Laptop 1 (source); omit with --auto")
    ap.add_argument("--laptop3", help="IP of Laptop 3 (destination); omit with --auto")
    ap.add_argument("--port", type=int, default=12347, help="MITM port for L1 -> L3 traffic")
    ap.add_argument("--back-port", type=int, default=12348, help="MITM port for L3 -> L1 traffic")
    ap.add_argument("--endpoint-port", type=int, default=12347, help="port the laptops listen on")
    ap.add_argument("--mode", default="pass", choices=MODES)
    ap.add_argument("--captures", default="captures")
    args = ap.parse_args()

    auto_peers = None
    l1, l3 = args.laptop1, args.laptop3
    if args.auto or not (l1 and l3):
        print("detecting the other laptops on the hotspot ...")
        peers, info = discover_lan_peers()
        print(f"  this laptop: {info.get('own')}   gateway: {info.get('gateway')}")
        print(f"  found: {peers or 'nothing - start the laptops, or pass --laptop1/--laptop3'}")
        if len(peers) >= 2:
            l1, l3, auto_peers = peers[0], peers[1], peers[:2]
    if not (l1 and l3):
        ap.error("could not auto-detect both laptops; pass --laptop1 and --laptop3")

    mitm = MITM(build_routes(l1, l3, args.port, args.back_port, args.endpoint_port),
                args.mode, capture_dir=args.captures, auto_peers=auto_peers)
    mitm.start()
    print("Attack modes" + __doc__.split("Attack modes")[1])
    try:
        while True:
            parts = input("mitm> ").strip().split()
            if not parts:
                continue
            cmd, rest = parts[0].lower(), parts[1:]
            try:
                if cmd == "q":
                    break
                elif cmd in MODES:
                    mitm.mode = cmd
                    print(f"mode = {cmd}")
                elif cmd == "mode" and rest:
                    mitm.mode = rest[0]
                    print(f"mode = {mitm.mode}")
                elif cmd == "analyze":
                    mitm.analyze(int(rest[0]) if rest else 0)
                elif cmd == "bruteforce":
                    mitm.bruteforce(float(rest[0]) if rest else 10.0)
                elif cmd == "resend":
                    mitm.resend_last_session()
                elif cmd == "status":
                    print(f"mode = {mitm.mode}; {len(mitm.sessions)} session(s) captured")
                    for s in mitm.sessions[-10:]:
                        print(f"  {s.route} from {s.client}: {len(s.messages())} msg -> {s.path}")
                else:
                    print("commands: pass|tamper|replay|inject|keyswap|drop, analyze [n], "
                          "bruteforce [sec], resend, status, q")
            except (ValueError, OSError) as exc:
                print("error:", exc)
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        mitm.stop()


if __name__ == "__main__":
    main()
