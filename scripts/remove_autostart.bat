@echo off
set "SHORTCUT=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\WiFiShare.lnk"
if exist "%SHORTCUT%" (
    del "%SHORTCUT%"
    echo WiFiShare auto-start removed.
) else (
    echo WiFiShare auto-start shortcut was not installed.
)
pause
