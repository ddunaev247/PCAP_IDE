@echo off
title PCAP IDE - SMSC and SS7 Inspector
cd /d "%~dp0"

set "PY_EXE="

for /d %%D in ("%LocalAppData%\Programs\Python\Python*") do (
  if exist "%%~D\python.exe" set "PY_EXE=%%~D\python.exe"
)
if defined PY_EXE goto :run_py

for /d %%D in ("%ProgramFiles%\Python*") do (
  if exist "%%~D\python.exe" set "PY_EXE=%%~D\python.exe"
)
if defined PY_EXE goto :run_py

for /d %%D in ("C:\Python*") do (
  if exist "%%~D\python.exe" set "PY_EXE=%%~D\python.exe"
)
if defined PY_EXE goto :run_py

for /f "delims=" %%P in ('where python 2^>nul') do (
  echo "%%~P" | findstr /i "WindowsApps" >nul
  if errorlevel 1 (
    if not defined PY_EXE set "PY_EXE=%%~P"
  )
)
if defined PY_EXE goto :run_py

where py >nul 2>nul
if %errorlevel% equ 0 (
  echo Starting PCAP IDE via py -3...
  py -3 "server.py" %*
  goto :end
)

echo [ERROR] python.exe not found in:
echo   %LocalAppData%\Programs\Python\Python*
echo   %ProgramFiles%\Python*
echo   C:\Python*
goto :end

:run_py
echo ========================================================
echo   Python: "%PY_EXE%"
echo   Script: "%~dp0server.py"
echo   URL:    http://127.0.0.1:8766/PCAP_IDE.html
echo ========================================================
"%PY_EXE%" "server.py" %*

:end
pause
