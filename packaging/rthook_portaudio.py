# PyInstaller runtime hook (Linux): let sounddevice find the PortAudio library bundled in the app.
import ctypes.util
import glob
import os
import sys

_orig = ctypes.util.find_library


def _find(name):
    if name == "portaudio":
        hits = glob.glob(os.path.join(getattr(sys, "_MEIPASS", ""), "libportaudio.so*"))
        if hits:
            return hits[0]
    return _orig(name)


ctypes.util.find_library = _find
