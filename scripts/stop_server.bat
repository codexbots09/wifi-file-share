@echo off
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
cd /d "%ROOT%"
if exist ".wifishare.pid" (
    set /p WSPID=<".wifishare.pid"
    taskkill /PID %WSPID% /F >nul 2>&1
    del ".wifishare.pid" >nul 2>&1
    echo WiFiShare server stopped (PID %WSPID%).
) else (
    echo No WiFiShare PID file found.
)
pause
