@echo off
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
set "TARGET=%ROOT%\start.bat"
set "SHORTCUT=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\WiFiShare.lnk"
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut('%SHORTCUT%'); $sc.TargetPath = '%TARGET%'; $sc.WorkingDirectory = '%ROOT%'; $sc.Save()"
echo WiFiShare auto-start installed!
echo It will start when you log in to Windows.
pause
