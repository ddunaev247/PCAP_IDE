@echo off
chcp 65001 > nul
title PCAP IDE — SMSC & SS7 Inspector
echo ========================================================
echo   Запуск PCAP IDE (http://127.0.0.1:8766)...
echo ========================================================
python server.py
pause
