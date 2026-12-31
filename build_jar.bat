@echo off
cd /d "%~dp0"
echo Building PCAP_IDE.jar...
if not exist "java\out" mkdir "java\out"
javac -encoding UTF-8 -d "java\out" "java\ErrorDictionary.java" "java\CaptureParser.java" "java\SmscAnalyzer.java" "java\PcapIdeDesktop.java"
if errorlevel 1 (
  echo Compilation failed. JDK ^(javac^) is required.
  pause
  exit /b 1
)
jar cfe "PCAP_IDE.jar" PcapIdeDesktop -C "java\out" .
if %errorlevel% equ 0 echo Done: PCAP_IDE.jar
pause
