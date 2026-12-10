@echo off
rem STEP 1 (on the host to check) - right-click > Run as administrator.
rem Collects raw evidence of the last 3 days into C:\IR_Collect_<host>_<time>.zip (no detection logic on the host).
rem Then analyse the zip on the analyst PC with run_analyze.cmd. Extra options are passed through.

net session >nul 2>&1
if errorlevel 1 (
  echo [!] Please right-click this file and choose "Run as administrator".
  pause
  exit /b 1
)

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Collect-IRData.ps1" %*
echo.
pause