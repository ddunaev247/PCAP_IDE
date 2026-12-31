@echo off
chcp 65001 > nul
title PCAP IDE — SMSC & SS7 Inspector
cd /d "%~dp0"

set "PY_EXE="

rem 1. Поиск Python в стандартных каталогах Programs\Python (например Python314, Python313, Python312...)
for /d %%D in ("%LocalAppData%\Programs\Python\Python*") do (
  if exist "%%~D\python.exe" set "PY_EXE=%%~D\python.exe"
)
if not defined PY_EXE (
  for /d %%D in ("%ProgramFiles%\Python*") do (
    if exist "%%~D\python.exe" set "PY_EXE=%%~D\python.exe"
  )
)
if not defined PY_EXE (
  for /d %%D in ("C:\Python*") do (
    if exist "%%~D\python.exe" set "PY_EXE=%%~D\python.exe"
  )
)

rem 2. Fallback через PATH или Python Launcher (py.exe)
if not defined PY_EXE (
  for /f "delims=" %%P in ('where python 2^>nul') do (
    if not defined PY_EXE (
      echo %%P | findstr /i "WindowsApps" >nul || set "PY_EXE=%%P"
    )
  )
)

if defined PY_EXE (
  echo ========================================================
  echo   Запуск PCAP IDE: "%PY_EXE%" "%~dp0server.py"
  echo   Адрес: http://127.0.0.1:8766/PCAP_IDE.html
  echo ========================================================
  "%PY_EXE%" "%~dp0server.py" %*
  goto :end
)

where py >nul 2>nul
if %errorlevel% equ 0 (
  echo Запуск PCAP IDE через py -3 "%~dp0server.py"...
  py -3 "%~dp0server.py" %*
  goto :end
)

echo [ОШИБКА] Не найден python.exe!
echo Проверены каталоги:
echo   %LocalAppData%\Programs\Python\Python*\python.exe
echo   %ProgramFiles%\Python*\python.exe
echo   C:\Python*\python.exe
echo Установите Python 3 или укажите путь к python.exe в run.bat.

:end
pause
