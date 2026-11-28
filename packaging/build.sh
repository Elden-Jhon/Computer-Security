#!/usr/bin/env bash
# Builds the standalone app on macOS (dist/SecureVoice.app) or Linux (dist/SecureVoice).
# Linux needs PortAudio at build time:  sudo apt install libportaudio2 python3-tk
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .build-venv
source .build-venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt pyinstaller
python packaging/make_icon.py
pyinstaller packaging/SecureVoice.spec --noconfirm --clean
echo "Done: $(ls -d dist/SecureVoice*)"
