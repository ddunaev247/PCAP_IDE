@echo off
cd /d "%~dp0"
echo Building standalone PCAP_IDE.exe via PyInstaller...

if not exist ".venv\Scripts\python.exe" (
  python -m venv .venv
)
".venv\Scripts\python.exe" -m pip install --upgrade pip pyinstaller
if errorlevel 1 (
  echo Failed to install PyInstaller.
  pause
  exit /b 1
)

".venv\Scripts\pyinstaller.exe" --noconfirm --clean --onefile --name PCAP_IDE --add-data "PCAP_IDE.html;." --hidden-import tkinter --hidden-import tkinter.filedialog server.py
if errorlevel 1 (
  echo Build failed.
  pause
  exit /b 1
)

echo Built successfully: dist\PCAP_IDE.exe
pause
