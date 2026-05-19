@echo off
setlocal
cd /d "%~dp0\.."
python windows_startup_auditor\startup_auditor_qt.py
if errorlevel 1 pause
