@echo off
setlocal
powershell.exe -NoProfile -File "%~dp0app\Test-AppleConnection.ps1"
if errorlevel 1 echo Connection diagnostic could not complete.
pause
