@echo off
chcp 65001 > nul
title PCAP IDE (Java Client)
cd /d "%~dp0"
echo ========================================================
echo   Запуск PCAP IDE через Java...
echo ========================================================

where javac >nul 2>nul
if %errorlevel% equ 0 (
  mkdir "%~dp0java\out" 2>nul
  javac -encoding UTF-8 -d "%~dp0java\out" "%~dp0java\PcapIdeApp.java"
  if %errorlevel% neq 0 (
    echo Ошибка компиляции Java.
    pause
    exit /b 1
  )
  java -cp "%~dp0java\out" PcapIdeApp %1
) else (
  java "%~dp0java\PcapIdeApp.java" %1
)
pause
