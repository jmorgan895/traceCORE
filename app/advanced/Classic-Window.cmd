@echo off
rem Opens the version 4.6 single-page window (no forensic toolkit modules). START-HERE.cmd is the normal way in.
set "RAR_ROOT=%~dp0..\"
set "RAR_TMP=%RAR_ROOT%Reports\_temp\c%RANDOM%%RANDOM%"
mkdir "%RAR_TMP%" >nul 2>&1
set "TEMP=%RAR_TMP%"
set "TMP=%RAR_TMP%"
start "" /b powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%RAR_ROOT%Review-RemoteAccess-GUI.ps1"
