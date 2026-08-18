@echo off
setlocal
title Smart card / client certificate diagnostic

rem Double-clickable launcher. Bypasses the PowerShell execution policy for this
rem process only, without changing anything on the machine.

set "SCRIPT=%~dp0Diag-SmartCardTLS.ps1"

if not exist "%SCRIPT%" (
  echo.
  echo   ERROR: Diag-SmartCardTLS.ps1 was not found next to this file.
  echo   Keep both files in the same folder.
  echo.
  pause
  exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
echo.
pause
endlocal
