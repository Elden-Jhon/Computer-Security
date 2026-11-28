"""Where the app keeps its files.

* Run from source (python -m securevoice.gui): the current folder, as before
  (keys/, inbox/, captures/, securevoice_gui.json).
* Run as the packaged executable: a "SecureVoice" folder in the user's home
  folder, so keys and received messages survive replacing the .exe.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def data_dir() -> Path:
    d = Path.home() / "SecureVoice" if is_frozen() else Path.cwd()
    d.mkdir(parents=True, exist_ok=True)
    return d


def keys_dir() -> Path:
    d = data_dir() / "keys"
    d.mkdir(parents=True, exist_ok=True)
    return d


def inbox_dir() -> Path:
    return data_dir() / "inbox"


def captures_dir() -> Path:
    return data_dir() / "captures"


def settings_file() -> Path:
    return data_dir() / "securevoice_gui.json"


def open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("win"):
        os.startfile(path)                                   # type: ignore[attr-defined]
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])
