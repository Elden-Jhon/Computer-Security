"""Architecture and packet-format figures for the paper and slides:  python docs/make_diagrams.py"""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

FIG = Path(__file__).parent / "figures"
INK, MUTED, LINE = "#0b0b0b", "#52514e", "#8a8984"
TEAL_F, TEAL_E = "#e1f5ee", "#0f6e56"
CORAL_F, CORAL_E = "#faece7", "#993c1d"
GRAY_F, GRAY_E = "#f1efe8", "#5f5e5a"
BLUE_F, BLUE_E = "#e6f1fb", "#185fa5"


def box(ax, x, y, w, h, title, sub, fc, ec):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.12",
                                fc=fc, ec=ec, lw=0.9))
    ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontsize=9.5, color=ec, weight="bold")
    ax.text(x + w / 2, y + h * 0.3, sub, ha="center", va="center", fontsize=7.5, color=ec, linespacing=1.3)


def arrow(ax, x1, y1, x2, y2, text=None, ty=0.0):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=9, color=LINE, lw=1))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + ty, text, ha="center", va="center", fontsize=6.8, color=MUTED)


def architecture():
    fig, ax = plt.subplots(figsize=(7.2, 3.0), dpi=220)
    ax.set_xlim(0, 12); ax.set_ylim(0, 5); ax.axis("off")
    box(ax, 0.2, 2.6, 3.2, 1.8, "Laptop 1 - source", "record voice (WAV)\nRSA sign + wrap keys\nAES-256-CBC + HMAC", TEAL_F, TEAL_E)
    box(ax, 4.4, 2.6, 3.2, 1.8, "Laptop 2 - MITM", "relay ports 12347/12348\npassive: sniff, analyse\nactive: tamper, replay ...", CORAL_F, CORAL_E)
    box(ax, 8.6, 2.6, 3.2, 1.8, "Laptop 3 - destination", "verify RSA signature\ncheck HMAC + sequence\ndecrypt, play voice", TEAL_F, TEAL_E)
    arrow(ax, 3.45, 3.85, 4.35, 3.85, "to :12347", 0.22)
    arrow(ax, 7.65, 3.85, 8.55, 3.85, "to :12347", 0.22)
    arrow(ax, 8.55, 3.15, 7.65, 3.15, "to :12348", -0.22)
    arrow(ax, 4.35, 3.15, 3.45, 3.15, "to :12347", -0.22)
    steps = [("1  CHALLENGE", "16 random bytes from receiver"),
             ("2  HANDSHAKE", "RSA-OAEP(keys) + RSA-PSS sig"),
             ("3  MESSAGE", "seq | IV | AES-CBC | HMAC")]
    for i, (a, b) in enumerate(steps):
        x = 0.2 + i * 4.2
        ax.add_patch(FancyBboxPatch((x, 0.35), 3.4, 1.35, boxstyle="round,pad=0,rounding_size=0.1",
                                    fc=GRAY_F, ec=GRAY_E, lw=0.7))
        ax.text(x + 0.2, 1.2, a, fontsize=8.5, color=GRAY_E, weight="bold", va="center")
        ax.text(x + 0.2, 0.72, b, fontsize=7.3, color=GRAY_E, va="center")
        if i < 2:
            arrow(ax, x + 3.45, 1.02, x + 4.15, 1.02)
    ax.text(0.2, 1.95, "Per connection (one session, fresh keys, each direction separate):", fontsize=7.5, color=MUTED)
    fig.tight_layout(pad=0.3)
    fig.savefig(FIG / "architecture.png")
    plt.close(fig)


def packet():
    fig, ax = plt.subplots(figsize=(7.2, 1.35), dpi=220)
    ax.set_xlim(0, 12); ax.set_ylim(0, 2.2); ax.axis("off")
    parts = [("seq", "8 B", 1.3, GRAY_F, GRAY_E), ("IV", "16 B", 1.8, GRAY_F, GRAY_E),
             ("AES-256-CBC ciphertext", "n x 16 B (padded voice)", 6.2, BLUE_F, BLUE_E),
             ("HMAC-SHA256", "32 B", 2.3, CORAL_F, CORAL_E)]
    x = 0.2
    for name, size, w, fc, ec in parts:
        ax.add_patch(FancyBboxPatch((x, 0.75), w - 0.08, 1.0, boxstyle="round,pad=0,rounding_size=0.06", fc=fc, ec=ec, lw=0.8))
        ax.text(x + w / 2, 1.38, name, ha="center", va="center", fontsize=8.5, color=ec, weight="bold")
        ax.text(x + w / 2, 1.0, size, ha="center", va="center", fontsize=7.2, color=ec)
        x += w
    ax.annotate("", xy=(0.2, 0.45), xytext=(9.5, 0.45), arrowprops=dict(arrowstyle="<->", color=LINE, lw=0.8))
    ax.text(4.85, 0.18, "authenticated by the HMAC tag (verified BEFORE decryption)", ha="center", fontsize=7.2, color=MUTED)
    fig.tight_layout(pad=0.2)
    fig.savefig(FIG / "packet_format.png")
    plt.close(fig)


if __name__ == "__main__":
    FIG.mkdir(exist_ok=True)
    architecture(); packet()
