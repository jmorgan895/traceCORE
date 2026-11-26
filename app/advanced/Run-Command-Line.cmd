@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Review-RemoteAccess.ps1" -BaselinePath "%~dp0..\ScreenConnect-baseline.json" -OutputDirectory "%~dp0..\Reports" -OpenReport
pause
