@echo off
cd /d "%~dp0"
echo Building PCAP_IDE_Desktop.jar and PCAP_IDE_Web.jar...
if not exist "java\out_desktop" mkdir "java\out_desktop"
if not exist "java\out_web" mkdir "java\out_web"

javac -encoding UTF-8 -d "java\out_desktop" "java\ErrorDictionary.java" "java\CaptureParser.java" "java\SmscAnalyzer.java" "java\PcapIdeDesktop.java"
if errorlevel 1 (
  echo Compilation failed. JDK ^(javac^) is required.
  pause
  exit /b 1
)
jar cfe "PCAP_IDE_Desktop.jar" PcapIdeDesktop -C "java\out_desktop" .

javac -encoding UTF-8 -d "java\out_web" "java\PcapIdeApp.java"
if errorlevel 1 (
  echo Compilation of PcapIdeApp failed.
  pause
  exit /b 1
)
copy /y "PCAP_IDE.html" "java\out_web\PCAP_IDE.html" >nul
jar cfe "PCAP_IDE_Web.jar" PcapIdeApp -C "java\out_web" .

if %errorlevel% equ 0 echo Done: PCAP_IDE_Desktop.jar and PCAP_IDE_Web.jar
pause
