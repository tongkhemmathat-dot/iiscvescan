@echo off
rem NemesIIS / iis2bleed launcher - right-click > Run as administrator.
rem Window and IIS log copy start 2026-12-07 00:00 UTC, the day before CVE-2026-142748 /
rem CVE-2026-145705 were disclosed (2026-12-08). Extra options are passed through.

net session >nul 2>&1
if errorlevel 1 (
  echo [!] Please right-click this file and choose "Run as administrator".
  pause
  exit /b 1
)

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-IRTriage.ps1" -DebugLog -SinceUtc "2026-12-07 00:00" %*
echo.
pause