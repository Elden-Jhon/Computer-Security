@echo off
REM Builds dist\SecureVoice.exe on a Windows PC that has Python 3.10+ installed.
REM Only the person BUILDING needs Python; the resulting .exe runs anywhere on Windows 10/11.
cd /d "%~dp0\.."
python -m venv .build-venv || goto :error
call .build-venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller || goto :error
python packaging\make_icon.py || goto :error
pyinstaller packaging\SecureVoice.spec --noconfirm --clean || goto :error
echo.
echo Done: dist\SecureVoice.exe
pause
exit /b 0
:error
echo Build failed.
pause
exit /b 1
