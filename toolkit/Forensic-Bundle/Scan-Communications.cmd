@echo off
setlocal
echo Offline local Outlook and Teams evidence collection.
echo No sign-in or installation. Preserve the full output folder.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Scan-Communications.ps1"
set "SCAN_RESULT=%ERRORLEVEL%"
echo Exit code: %SCAN_RESULT%
pause
exit /b %SCAN_RESULT%
