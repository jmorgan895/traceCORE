@echo off
setlocal
echo Startup checks only. Run this on a TEST Windows x64 computer first.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Check-Bundle.ps1" -SmokeTest -OutputDirectory "%TEMP%\Forensic-Bundle-Readiness"
set "CHECK_RESULT=%ERRORLEVEL%"
echo.
echo Check exit code: %CHECK_RESULT%
pause
exit /b %CHECK_RESULT%
