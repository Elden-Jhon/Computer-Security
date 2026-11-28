"""Animated GIF for the slides: a packet crosses the MITM; a tampered one is rejected.
    python docs/make_gif.py"""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

W, H, S = 960, 360, 2                      # draw at 2x, downsample for smooth edges
NAVY, INK, MUTED = (15, 27, 45), (30, 41, 59), (100, 116, 139)
TEAL, TEAL_BG = (13, 148, 136), (224, 247, 243)
CORAL, CORAL_BG = (220, 80, 48), (253, 236, 230)
OK, BAD, WHITE = (22, 128, 61), (200, 40, 40), (255, 255, 255)


def font(size, bold=False):
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    try:
        return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/{name}", size * S)
    except OSError:
        return ImageFont.load_default()


BOXES = [(40, "Laptop 1", "source", TEAL, TEAL_BG), (370, "Laptop 2", "MITM", CORAL, CORAL_BG),
         (700, "Laptop 3", "destination", TEAL, TEAL_BG)]


def frame(px, packet_color, label, mitm_note, dest_note, dest_color):
    im = Image.new("RGB", (W * S, H * S), WHITE)
    d = ImageDraw.Draw(im)
    for x, title, sub, ec, fc in BOXES:
        d.rounded_rectangle([x * S, 90 * S, (x + 220) * S, 210 * S], 14 * S, fill=fc, outline=ec, width=2 * S)
        d.text(((x + 110) * S, 135 * S), title, font=font(22, True), fill=ec, anchor="mm")
        d.text(((x + 110) * S, 170 * S), sub, font=font(16), fill=ec, anchor="mm")
    for x1, x2 in ((260, 370), (590, 700)):
        d.line([x1 * S, 150 * S, x2 * S, 150 * S], fill=MUTED, width=2 * S)
    if px is not None:
        half = max(46, d.textlength(label, font=font(14, True)) / S / 2 + 12)
        d.rounded_rectangle([(px - half) * S, 232 * S, (px + half) * S, 266 * S], 8 * S, fill=packet_color)
        d.text((px * S, 249 * S), label, font=font(14, True), fill=WHITE, anchor="mm")
    if mitm_note:
        d.text((480 * S, 300 * S), mitm_note, font=font(16, True), fill=CORAL, anchor="mm")
    if dest_note:
        d.text((810 * S, 300 * S), dest_note, font=font(16, True), fill=dest_color, anchor="mm")
    d.text((480 * S, 40 * S), "seq | IV | AES-256-CBC | HMAC-SHA256", font=font(18, True), fill=INK, anchor="mm")
    return im.resize((W, H), Image.LANCZOS)


def run(frames, tampered):
    lab = "packet"
    for px in range(150, 481, 22):
        frames.append((frame(px, NAVY, lab, "", "", OK), 60))
    if tampered:
        for _ in range(8):
            frames.append((frame(480, CORAL, "1 bit flipped", "MITM flips 1 bit", "", OK), 80))
    col = CORAL if tampered else NAVY
    lab2 = "tampered" if tampered else lab
    for px in range(480, 811, 22):
        frames.append((frame(px, col, lab2, "MITM flips 1 bit" if tampered else "relayed", "", OK), 60))
    note, c = (("HMAC mismatch - rejected", BAD) if tampered else ("HMAC ok - decrypted", OK))
    for _ in range(16):
        frames.append((frame(810, col, lab2, "MITM flips 1 bit" if tampered else "relayed", note, c), 90))


frames = []
run(frames, False)
run(frames, True)
out = Path(__file__).parent / "figures" / "tamper_demo.gif"
imgs = [f.convert("P", palette=Image.ADAPTIVE, colors=64) for f, _ in frames]
imgs[0].save(out, save_all=True, append_images=imgs[1:], duration=[d for _, d in frames], loop=0, optimize=True)
imgs[len(imgs) - 1].convert("RGB").save(out.with_name("tamper_demo_last.png"))
print(out, len(frames), "frames", out.stat().st_size // 1024, "KB")
