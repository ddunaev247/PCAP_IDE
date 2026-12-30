@echo off
chcp 65001 > nul
cd /d "%~dp0"
echo Сборка PCAP_IDE.jar...
mkdir "%~dp0java\out" 2>nul
javac -encoding UTF-8 -d "%~dp0java\out" "%~dp0java\ErrorDictionary.java" "%~dp0java\CaptureParser.java" "%~dp0java\SmscAnalyzer.java" "%~dp0java\PcapIdeDesktop.java"
if %errorlevel% neq 0 (
  echo Ошибка компиляции! Нужен JDK ^(javac^).
  pause
  exit /b 1
)
jar cfe "%~dp0PCAP_IDE.jar" PcapIdeDesktop -C "%~dp0java\out" .
if %errorlevel% equ 0 (
  echo Готово! Запускайте PCAP_IDE.jar двойным кликом.
)
pause
