@echo off
rem STEP 1 for NemesIIS / iis2bleed (CVE-2026-142748 / CVE-2026-145705) - right-click > Run as administrator.
rem Collects from 2026-12-07 00:00 UTC, the day before both CVEs were disclosed. Extra options are passed through.

net session >nul 2>&1
if errorlevel 1 (
  echo [!] Please right-click this file and choose "Run as administrator".
  pause
  exit /b 1
)

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Collect-IRData.ps1" -SinceUtc "2026-12-07 00:00" %*
echo.
pause