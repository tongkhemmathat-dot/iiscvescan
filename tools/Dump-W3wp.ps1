<#
.SYNOPSIS
  Memory dump of IIS worker processes WITHOUT taking the site down (evidence for in-memory NemesIIS implants,
  e.g. an Assembly.Load payload loaded through NemesIIS).

  Uses Sysinternals ProcDump with -r (reflect/clone): ProcDump clones the process with PssCaptureSnapshot and dumps
  the clone, so the live w3wp.exe is suspended only for a moment (milliseconds to ~1 s). The site keeps serving.
  Supported on Windows 8.1 / Server 2012 R2 and later. The process is NOT killed, recycled or restarted.

.BEFORE YOU RUN
  - Download ProcDump from Microsoft Sysinternals (procdump64.exe) and copy it to the server, or pass -ProcDump <path>.
  - Tell the SOC first: CrowdStrike / Trend may alert or block "process dump" behaviour. Ask them to allow it,
    or use the EDR's own memory collection (CrowdStrike RTR "memdump <pid>", Trend Vision One "Collect file/memory").
  - Write the dump to a different disk or a network share with enough free space (a w3wp dump is often 0.5–4 GB).
  - Do NOT recycle the app pool or run iisreset before the dump: that erases the in-memory implant.

.USAGE (elevated)
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Dump-W3wp.ps1 -OutDir E:\IR_dump
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Dump-W3wp.ps1 -OutDir \\fileserver\IR$\%COMPUTERNAME% -AppPool DefaultAppPool
  -AppPool   only dump the worker of these pools (default: every w3wp.exe)
  -ProcDump  path to procdump64.exe (default: next to this script, then PATH)
  Output: <OutDir>\w3wp_<pool>_<pid>_<time>.dmp, plus dump_manifest.csv (pool, PID, size, SHA256, start time, command line)
#>
param(
  [Parameter(Mandatory = $true)][string]$OutDir,
  [string[]]$AppPool = @(),
  [string]$ProcDump = ''
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ProcDump) {
  foreach ($c in @((Join-Path $here 'procdump64.exe'), (Join-Path $here 'procdump.exe'))) { if (Test-Path $c) { $ProcDump = $c; break } }
  if (-not $ProcDump) { $g = Get-Command procdump64.exe, procdump.exe -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { $ProcDump = $g.Source } }
}
if (-not $ProcDump -or -not (Test-Path $ProcDump)) { throw 'procdump64.exe not found. Download Sysinternals ProcDump and pass -ProcDump <path>.' }
$OutDir = [Environment]::ExpandEnvironmentVariables($OutDir)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$w3 = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'")
if (-not $w3.Count) { throw 'No w3wp.exe running (no IIS worker to dump).' }
$targets = foreach ($p in $w3) {
  $pool = if ($p.CommandLine -match '-ap "([^"]+)"') { $Matches[1] } else { 'unknown' }
  if ($AppPool.Count -and $AppPool -notcontains $pool) { continue }
  [pscustomobject]@{ Pid = $p.ProcessId; Pool = $pool; Started = $p.CreationDate; Cmd = $p.CommandLine; WS_MB = [math]::Round($p.WorkingSetSize / 1MB) }
}
if (-not $targets) { throw "No w3wp.exe for app pool(s): $($AppPool -join ', ')" }

$drive = (Get-Item $OutDir).PSDrive
if ($drive -and $drive.Free) {
  $need = ($targets | Measure-Object WS_MB -Sum).Sum * 1.5
  if (($drive.Free / 1MB) -lt $need) { throw ("Not enough free space on {0}: need ~{1} MB, free {2} MB" -f $drive.Name, [math]::Round($need), [math]::Round($drive.Free / 1MB)) }
}

$man = Join-Path $OutDir 'dump_manifest.csv'
foreach ($t in $targets) {
  $safe = ($t.Pool -replace '[^\w\.-]', '_')
  $file = Join-Path $OutDir ("w3wp_{0}_{1}_{2:yyyyMMdd_HHmmss}.dmp" -f $safe, $t.Pid, (Get-Date))
  Write-Host ("Dumping {0} PID {1} (~{2} MB working set) -> {3}" -f $t.Pool, $t.Pid, $t.WS_MB, $file) -ForegroundColor Cyan
  $sw = [Diagnostics.Stopwatch]::StartNew()
  & $ProcDump -accepteula -r -ma $t.Pid $file | Out-Host
  $sw.Stop()
  $alive = [bool](Get-Process -Id $t.Pid -ErrorAction SilentlyContinue)
  $ok = Test-Path $file
  $row = [pscustomobject]@{
    Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Host = $env:COMPUTERNAME; Pool = $t.Pool; Pid = $t.Pid; ProcessStarted = $t.Started
    File = $file; SizeMB = $(if ($ok) { [math]::Round((Get-Item $file).Length / 1MB) } else { 0 })
    SHA256 = $(if ($ok) { (Get-FileHash $file -Algorithm SHA256).Hash } else { 'DUMP FAILED' }); Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    ProcessStillRunning = $alive; CommandLine = $t.Cmd }
  if (Test-Path $man) { $row | Export-Csv $man -NoTypeInformation -Encoding UTF8 -Append } else { $row | Export-Csv $man -NoTypeInformation -Encoding UTF8 }
  $row | Format-List Pool, Pid, SizeMB, SHA256, Seconds, ProcessStillRunning | Out-Host
}
Write-Host "Done. Manifest: $man  (keep the SHA256 values with the evidence; compress + password-protect before moving)" -ForegroundColor Green
