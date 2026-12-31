@echo off
title PCAP IDE - Java Bridge
cd /d "%~dp0"

where javac >nul 2>nul
if %errorlevel% equ 0 (
  if not exist "java\out" mkdir "java\out"
  javac -encoding UTF-8 -d "java\out" "java\PcapIdeApp.java"
  if errorlevel 1 (
    echo Compilation failed.
    pause
    exit /b 1
  )
  java -cp "java\out" PcapIdeApp %1
) else (
  java "java\PcapIdeApp.java" %1
)
pause
