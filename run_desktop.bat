@echo off
chcp 65001 > nul
title PCAP IDE — Java Desktop
cd /d "%~dp0"

if exist "%~dp0PCAP_IDE.jar" (
  start "" javaw -jar "%~dp0PCAP_IDE.jar" %1
  exit /b 0
)

echo Компиляция и запуск Java Desktop приложения...
mkdir "%~dp0java\out" 2>nul
javac -encoding UTF-8 -d "%~dp0java\out" "%~dp0java\ErrorDictionary.java" "%~dp0java\CaptureParser.java" "%~dp0java\SmscAnalyzer.java" "%~dp0java\PcapIdeDesktop.java"
if %errorlevel% neq 0 (
  echo Ошибка компиляции Java. Проверьте наличие JDK ^(javac^).
  pause
  exit /b 1
)

start "" javaw -cp "%~dp0java\out" PcapIdeDesktop %1
