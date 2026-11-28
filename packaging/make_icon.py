"""Writes packaging/SecureVoice.ico (Windows), .icns (macOS) and .png from securevoice/icons.py."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from securevoice.icons import app_icon  # noqa: E402

img = app_icon(512)
img.save(HERE / "SecureVoice.png")
img.save(HERE / "SecureVoice.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
try:
    img.save(HERE / "SecureVoice.icns")
except Exception as exc:                      # icns support depends on the Pillow build
    print("icns skipped:", exc)
print("icons written to", HERE)
