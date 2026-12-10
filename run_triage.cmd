@echo off
rem IR triage launcher - right-click > Run as administrator.
rem Read-only. Results: C:\IR_Triage_<host>_<time>\ and .zip
rem Extra options are passed through, e.g.: run_triage.cmd -AllDrives -SinceUtc "2026-12-09 19:00"

net session >nul 2>&1
if errorlevel 1 (
  echo [!] Please right-click this file and choose "Run as administrator".
  pause
  exit /b 1
)

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

rem -DebugLog writes debug.log (timings, counts, skip/flag decisions) for rule tuning
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-IRTriage.ps1" -DebugLog %*
echo.
pause
