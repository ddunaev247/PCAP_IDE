@echo off
title PCAP IDE - Java Desktop
cd /d "%~dp0"

if exist "PCAP_IDE.jar" (
  start "" javaw -jar "PCAP_IDE.jar" %1
  exit /b 0
)

echo Compiling and starting Java Desktop...
if not exist "java\out" mkdir "java\out"
javac -encoding UTF-8 -d "java\out" "java\ErrorDictionary.java" "java\CaptureParser.java" "java\SmscAnalyzer.java" "java\PcapIdeDesktop.java"
if errorlevel 1 (
  echo Compilation failed. Make sure JDK ^(javac^) is installed.
  pause
  exit /b 1
)

start "" javaw -cp "java\out" PcapIdeDesktop %1
