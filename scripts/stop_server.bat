@echo off
setlocal enabledelayedexpansion
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
cd /d "%ROOT%"

if not exist ".wifishare.pid" (
    echo [!] No .wifishare.pid file found. Server may not be running.
    pause
    exit /b 1
)

set /p WSPID=<".wifishare.pid"
set "WSPID=!WSPID: =!"
if "!WSPID!"=="" (
    echo [!] .wifishare.pid is empty.
    del ".wifishare.pid" >nul 2>&1
    pause
    exit /b 1
)

powershell -NoProfile -Command "$p = Get-CimInstance Win32_Process -Filter \"ProcessId=!WSPID!\" -ErrorAction SilentlyContinue; if ($p -and $p.CommandLine -match 'server\.py') { exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo [!] PID !WSPID! is not a running Wifi File Share server ^(stale PID file^).
    del ".wifishare.pid" >nul 2>&1
    pause
    exit /b 1
)

taskkill /PID !WSPID! /F >nul 2>&1
if errorlevel 1 (
    echo [!] Failed to stop server ^(PID !WSPID!^). Try closing the server window or running as Administrator.
    pause
    exit /b 1
)

del ".wifishare.pid" >nul 2>&1
echo [OK] Wifi File Share server stopped ^(PID !WSPID!^).
pause
