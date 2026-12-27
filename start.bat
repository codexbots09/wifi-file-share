@echo off
title Wifi File Share - Personal File Server
cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 (
    echo [!] Python 3 was not found. Please install Python 3.9+ from https://python.org
    pause
    exit /b 1
)

python -c "import cryptography" >nul 2>&1
if errorlevel 1 (
    if exist "requirements.txt" (
        echo [*] First-time setup: installing HTTPS dependencies...
        python -m pip install -q -r requirements.txt
    )
)

python server.py %*
pause
