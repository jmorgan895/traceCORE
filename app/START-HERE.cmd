@echo off
setlocal
rem traceCORE - portable (signed releases also have traceCORE.exe, which does the same): everything is found relative to this file (%~dp0).
rem Asks Windows for administrator rights (best evidence coverage), then opens the start window (IT health check, computer usage timeline or incident trace).
set "RAR_ROOT=%~dp0"
set "RAR_SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell.exe -NoProfile -Command "try { Start-Process -FilePath $env:RAR_SELF -Verb RunAs -ErrorAction Stop; exit 0 } catch { exit 1 }"
  if not errorlevel 1 exit /b 0
  echo Administrator rights were declined. Continuing with limited coverage...
)
rem Files copied from a downloaded ZIP carry an internet marker; clear it for this tool's own files only.
rem The Reports folder (evidence) is skipped so earlier cases are never touched.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath $env:RAR_ROOT -Force | Where-Object { $_.Name -ne 'Reports' } | ForEach-Object { if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -Recurse -File } else { $_ } } | Unblock-File -ErrorAction SilentlyContinue" >nul 2>&1
rem Keep every temporary file on this drive (not in the examined computer's own temp folder).
rem One temp folder per session (a run still working in the background keeps its own); old ones are removed.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath (Join-Path $env:RAR_ROOT 'Reports\_temp') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-2) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue" >nul 2>&1
set "RAR_TMP=%RAR_ROOT%Reports\_temp\s%RANDOM%%RANDOM%"
mkdir "%RAR_TMP%" >nul 2>&1
set "TEMP=%RAR_TMP%"
set "TMP=%RAR_TMP%"
set "RAR_PORTABLE=1"
cd /d "%RAR_ROOT%"
start "" /b powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%RAR_ROOT%Start-Menu.ps1"
exit /b 0
