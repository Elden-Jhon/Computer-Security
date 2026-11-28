"""Small line icons drawn with Pillow (no image files, no icon fonts needed)."""
from __future__ import annotations

from PIL import Image, ImageDraw

SS = 4  # supersampling for smooth edges


def _canvas(size: int):
    im = Image.new("RGBA", (size * SS, size * SS), (0, 0, 0, 0))
    return im, ImageDraw.Draw(im), size * SS


def _done(im: Image.Image, size: int) -> Image.Image:
    return im.resize((size, size), Image.LANCZOS)


def _rgb(color: str):
    color = color.lstrip("#")
    return tuple(int(color[i:i + 2], 16) for i in (0, 2, 4)) + (255,)


def shield(size: int, color: str, fill: str | None = None) -> Image.Image:
    im, d, s = _canvas(size)
    c, w = _rgb(color), max(2, s // 14)
    pts = [(s * .5, s * .08), (s * .86, s * .2), (s * .82, s * .55), (s * .5, s * .92),
           (s * .18, s * .55), (s * .14, s * .2)]
    d.polygon(pts, fill=_rgb(fill) if fill else None)
    d.line(pts + [pts[0]], fill=c, width=w, joint="curve")
    # keyhole
    d.ellipse([s * .42, s * .34, s * .58, s * .5], fill=c)
    d.polygon([(s * .46, s * .46), (s * .54, s * .46), (s * .57, s * .68), (s * .43, s * .68)], fill=c)
    return _done(im, size)


def mic(size: int, color: str) -> Image.Image:
    im, d, s = _canvas(size)
    c, w = _rgb(color), max(2, s // 12)
    d.rounded_rectangle([s * .36, s * .1, s * .64, s * .6], radius=s * .14, fill=c)
    d.arc([s * .22, s * .3, s * .78, s * .74], 0, 180, fill=c, width=w)
    d.line([s * .5, s * .74, s * .5, s * .88], fill=c, width=w)
    d.line([s * .34, s * .88, s * .66, s * .88], fill=c, width=w)
    return _done(im, size)


def eye(size: int, color: str) -> Image.Image:
    im, d, s = _canvas(size)
    c, w = _rgb(color), max(2, s // 14)
    d.arc([s * .06, s * .22, s * .94, s * 1.02], 200, 340, fill=c, width=w)
    d.arc([s * .06, -s * .02, s * .94, s * .78], 20, 160, fill=c, width=w)
    d.ellipse([s * .37, s * .37, s * .63, s * .63], fill=c)
    return _done(im, size)


def play(size: int, color: str) -> Image.Image:
    im, d, s = _canvas(size)
    d.polygon([(s * .3, s * .2), (s * .3, s * .8), (s * .82, s * .5)], fill=_rgb(color))
    return _done(im, size)


def app_icon(size: int = 256) -> Image.Image:
    """Rounded square with a shield: used for the window and the .exe icon."""
    im, d, s = _canvas(size)
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=s * .22, fill=_rgb("#0f172a"))
    sh = shield(int(size * .7), "#2dd4bf", "#123a3a")
    out = _done(im, size)
    out.alpha_composite(sh, ((size - sh.width) // 2, (size - sh.height) // 2))
    return out
