@echo off
rem STEP 2 (on the ANALYST PC, not on the investigated host).
rem Drag an IR_Collect_*.zip (or its folder) onto this file, or run:  run_analyze.cmd C:\cases\IR_Collect_HOST_xxx.zip
rem Results: <zip name>_analysis\summary.txt and FINDINGS.csv. Administrator is not required.

if "%~1"=="" (
  echo Usage: drag an IR_Collect_*.zip onto run_analyze.cmd, or run: run_analyze.cmd ^<zip or folder^>
  pause
  exit /b 1
)
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Analyze-IRData.ps1" -Path "%~1" -DebugLog %2 %3 %4 %5 %6
echo.
pause