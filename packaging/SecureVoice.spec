# PyInstaller build recipe:  pyinstaller packaging/SecureVoice.spec --noconfirm
# Produces dist/SecureVoice.exe (Windows), dist/SecureVoice.app (macOS) or dist/SecureVoice (Linux):
# one file that needs no Python and no pip installs on the target machine.
import glob
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

HERE = Path(SPECPATH)
ROOT = HERE.parent
icon = {"win32": "SecureVoice.ico", "darwin": "SecureVoice.icns"}.get(sys.platform, "SecureVoice.png")
icon = str(HERE / icon) if (HERE / icon).exists() else None

binaries, hooks = [], []
if sys.platform.startswith("linux"):                 # bundle PortAudio so audio works without apt
    libs = sorted(glob.glob("/usr/lib/x86_64-linux-gnu/libportaudio.so.2*") +
                  glob.glob("/usr/lib/libportaudio.so.2*"))
    if libs:
        binaries.append((libs[0], "."))
    hooks.append(str(HERE / "rthook_portaudio.py"))

a = Analysis(
    [str(HERE / "securevoice_app.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=collect_data_files("customtkinter"),
    hiddenimports=["securevoice.node", "securevoice.mitm", "securevoice.cryptanalysis",
                   "sounddevice", "_cffi_backend", "PIL._tkinter_finder",
                   "cryptography.hazmat.primitives.kdf.pbkdf2"],
    runtime_hooks=hooks,
    excludes=["pytest", "IPython", "jupyter", "notebook", "pandas", "scipy", "PyQt5", "PySide6",
              "matplotlib.backends.backend_qt5agg", "matplotlib.backends.backend_qtagg"],
    noarchive=False,
)
pyz = PYZ(a.pure)

if sys.platform == "darwin":
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="SecureVoice", console=False, icon=icon)
    coll = COLLECT(exe, a.binaries, a.datas, name="SecureVoice")
    app = BUNDLE(coll, name="SecureVoice.app", icon=icon, bundle_identifier="edu.msa.securevoice",
                 info_plist={"NSMicrophoneUsageDescription": "SecureVoice records the voice message you send.",
                             "NSHighResolutionCapable": True})
else:
    exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="SecureVoice", console=False, icon=icon,
              upx=False, runtime_tmpdir=None)
