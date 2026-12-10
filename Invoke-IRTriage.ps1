<#
.SYNOPSIS
  Read-only incident triage for any Windows host suspected of compromise (IIS web servers and others).
  Compatible: Windows 7 / Server 2008 R2 and newer, Windows PowerShell 2.0 - 5.1 and PowerShell 7+,
  any OS language, 32- or 64-bit PowerShell, with or without IIS / SQL Server.

  Answers two questions:
    1. Were files dropped / persistence planted?  (webshells, payloads, tasks, services, run keys, WMI, IIS modules, accounts)
    2. Are there signs of data theft?            (archives/dumps/DB backups staged, exfil and remote-access tools,
                                                  outbound connections, BITS transfers, credential dumping)

.DESCRIPTION
  Changes nothing on the system. It only reads, and writes results to -OutDir
  (one CSV per check, summary.txt + FINDINGS.csv, copies of key EVTX) and zips that folder.

  Generic: no incident-specific defaults. Incident IOCs are loaded from ioc.txt next to the script
  (one value per line; IPv4 addresses become IP IOCs, anything else a string/file-name IOC; '#' = comment).

  Easiest: right-click run_triage.cmd -> Run as administrator.
  Or from an elevated prompt:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1                 (last 3 days)
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -Days 7
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -SinceUtc "2026-12-09 19:00" -AllDrives
    powershell ... -IocFile D:\case\ioc.txt -IocIp "1.2.3.4,5.6.7.8" -IocString "evil.bat,badstring"

.PARAMETER Days        Window = the last N days (default 3). Ignored when -SinceUtc is given.
.PARAMETER SinceUtc    Start of the suspicious window in UTC, e.g. "2026-12-09 19:00".
.PARAMETER IisLogDays  Copy raw IIS / HTTPERR logs of the last N days into the output (default = Days; 0 = do not copy).
.PARAMETER MaxIisLogMB Size cap for copied IIS logs (default 2048 MB; newest files first).
.PARAMETER IocFile     IOC list file (default: ioc.txt next to the script, when present).
.PARAMETER AllDrives   Scan every fixed drive for new/changed files (slower). Default: usual drop locations + web roots.
.PARAMETER OutDir      Output folder (default C:\IR_Triage_<host>_<time>).
#>
param(
  [int]$Days = 3,
  [string]$SinceUtc = '',
  [int]$IisLogDays = -1,
  [int]$MaxIisLogMB = 2048,
  [string]$OutDir = '',
  [string]$IocFile = '',
  [string[]]$IisLogDir = @(),  # extra IIS log folders (logs moved off the default path, or offline copies)
  [string[]]$IocIp = @(),
  [string[]]$IocString = @(),
  [switch]$AllDrives,
  [switch]$SkipUserProfiles,
  [switch]$DebugLog,           # write debug.log (timings, counts, skip/flag decisions) for rule tuning
  [int]$MaxContentMB = 5
)

# ----------------------------------------------------------------- bootstrap
$ScriptVersion = '1.0.1'   # https://github.com/tongkhemmathat-dot/iiscvescan
# accept comma-separated lists (needed when called with -File)
$IocIp     = @($IocIp     | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$IocString = @($IocString | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
# IOC file: explicit -IocFile, else ioc.txt beside the script
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $IocFile -and $ScriptDir -and (Test-Path (Join-Path $ScriptDir 'ioc.txt'))) { $IocFile = Join-Path $ScriptDir 'ioc.txt' }
if ($IocFile -and (Test-Path -LiteralPath $IocFile)) {
  foreach ($line in @(Get-Content -LiteralPath $IocFile)) {
    $v = ($line -replace '#.*$', '').Trim()
    if (-not $v) { continue }
    if ($v -match '^\d{1,3}(\.\d{1,3}){3}$') { $IocIp += $v } else { $IocString += $v }
  }
}
$IocIp = @($IocIp | Select-Object -Unique); $IocString = @($IocString | Select-Object -Unique)
# SHA-256 IOCs are matched against file hashes (not searched as text)
$IocHashes = @($IocString | Where-Object { $_ -match '^[0-9A-Fa-f]{64}$' } | ForEach-Object { $_.ToLower() })
$IocString = @($IocString | Where-Object { $_ -notmatch '^[0-9A-Fa-f]{64}$' })
$IisLogDir = @($IisLogDir | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
# analysis window
if ($Days -lt 1) { $Days = 1 }
if ($SinceUtc) {
  try { $SinceUtcDt = [datetime]::Parse($SinceUtc, [Globalization.CultureInfo]::InvariantCulture) } catch { Write-Host "Bad -SinceUtc '$SinceUtc' (use yyyy-MM-dd HH:mm)" -ForegroundColor Red; exit 2 }
} else { $SinceUtcDt = (Get-Date).ToUniversalTime().AddDays(-$Days) }
if ($IisLogDays -lt 0) { $IisLogDays = [int][math]::Max($Days, [math]::Ceiling(((Get-Date).ToUniversalTime() - $SinceUtcDt).TotalDays - 0.01)) }

# 32-bit PowerShell on 64-bit Windows sees a redirected System32/registry: relaunch 64-bit
if ($env:PROCESSOR_ARCHITEW6432 -and [IntPtr]::Size -eq 4) {
  $ps64 = "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe"
  if (Test-Path $ps64) {
    Write-Host 'Relaunching in 64-bit PowerShell...'
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $MyInvocation.MyCommand.Path,
           '-SinceUtc', $SinceUtcDt.ToString('yyyy-MM-dd HH:mm:ss'), '-IisLogDays', $IisLogDays, '-MaxIisLogMB', $MaxIisLogMB,
           '-MaxContentMB', $MaxContentMB)
    if ($IocIp.Count) { $a += @('-IocIp', ($IocIp -join ',')) }
    if (($IocString + $IocHashes).Count) { $a += @('-IocString', (@($IocString + $IocHashes) -join ',')) }
    if ($IocFile) { $a += @('-IocFile', $IocFile) }
    if ($IisLogDir.Count) { $a += @('-IisLogDir', ($IisLogDir -join ',')) }
    if ($OutDir) { $a += @('-OutDir', $OutDir) }
    if ($AllDrives) { $a += '-AllDrives' }
    if ($SkipUserProfiles) { $a += '-SkipUserProfiles' }
    if ($DebugLog) { $a += '-DebugLog' }
    & $ps64 $a
    exit $LASTEXITCODE
  }
}

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$PSv = $PSVersionTable.PSVersion.Major
if (-not $OutDir) { $OutDir = "$env:SystemDrive\IR_Triage_$($env:COMPUTERNAME)_$(Get-Date -Format yyyyMMdd_HHmmss)" }
$Since = [datetime]::SpecifyKind($SinceUtcDt, 'Utc').ToLocalTime()
$SinceUtc = $SinceUtcDt.ToString('yyyy-MM-dd HH:mm')
$null  = New-Item -ItemType Directory -Force -Path $OutDir
$null  = New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'evtx')
$Transcript = $false
try { Start-Transcript -Path (Join-Path $OutDir 'console.log') -ErrorAction Stop | Out-Null; $Transcript = $true } catch { }

# ----------------------------------------------------------------- debug / error logging
# errors.log is always written (errors are otherwise silenced); debug.log only with -DebugLog
$MaximumErrorCount = 10000
$Error.Clear()
$ErrFile = Join-Path $OutDir 'errors.log'
$DbgWriter = $null
if ($DebugLog) { try { $DbgWriter = New-Object IO.StreamWriter((Join-Path $OutDir 'debug.log'), $true, [Text.Encoding]::UTF8); $DbgWriter.AutoFlush = $true } catch { } }
$script:StepName = 'bootstrap'; $script:StepStart = Get-Date; $script:StepFind0 = 0; $script:RunStart = Get-Date
$StepTimes = New-Object System.Collections.ArrayList
function Dbg([string]$m) { if ($DbgWriter) { try { $DbgWriter.WriteLine(('{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss.fff'), $script:StepName, $m)) } catch { } } }
function Flush-Errors {
  if ($Error.Count -eq 0) { return }
  $items = @($Error); [array]::Reverse($items)
  $rows = @(foreach ($er in $items) {
    $msg = ''; try { $msg = $er.Exception.Message } catch { $msg = [string]$er }
    $where = ''; try { if ($er.InvocationInfo -and $er.InvocationInfo.ScriptLineNumber) { $where = "line $($er.InvocationInfo.ScriptLineNumber): $($er.InvocationInfo.Line.Trim())" } } catch { }
    $full = (($msg -replace '\s+', ' ') + ' || ' + ($where -replace '\s+', ' '))
    # group messages that only differ by path / number
    $key = $full -replace "'[A-Za-z]:\\[^']*'", "'<path>'" -replace '"[A-Za-z]:\\[^"]*"', '"<path>"' -replace '\b0x[0-9A-Fa-f]+\b', '<hex>'
    Obj 'Key' $key 'Full' $full
  })
  $grouped = @($rows | Group-Object Key | Sort-Object Count -Descending)
  $out = @("##### step: $($script:StepName)  ($($Error.Count) errors, $($grouped.Count) distinct)")
  foreach ($g in $grouped) {
    $n = $g.Name; if ($n.Length -gt 600) { $n = $n.Substring(0, 600) + '...' }
    $out += ('{0,5} x {1}' -f $g.Count, $n)
    if ($g.Name -match '<path>') { $ex1 = @($g.Group)[0].Full; if ($ex1.Length -gt 400) { $ex1 = $ex1.Substring(0, 400) + '...' }; $out += "        e.g. $ex1" }
  }
  $out | Out-File -FilePath $ErrFile -Append -Encoding UTF8
  Dbg "errors in step: $($Error.Count) ($($grouped.Count) distinct) -> errors.log"
  $Error.Clear()
}

# ----------------------------------------------------------------- compatibility helpers (PS 2.0 safe)
function Obj {   # Obj 'Name1' $v1 'Name2' $v2 ...  -> ordered PSObject
  $o = New-Object PSObject
  for ($i = 0; $i -lt $args.Count; $i += 2) { Add-Member -InputObject $o -MemberType NoteProperty -Name $args[$i] -Value $args[$i + 1] }
  $o
}
$HasWmiCmd = [bool](Get-Command Get-WmiObject -ErrorAction SilentlyContinue)
function Get-Wmi([string]$Class, [string]$Filter = '', [string]$Namespace = 'root\cimv2') {
  $p = @{ Namespace = $Namespace; ErrorAction = 'SilentlyContinue' }
  if ($Filter) { $p['Filter'] = $Filter }
  if ($HasWmiCmd) { Get-WmiObject -Class $Class @p } else { Get-CimInstance -ClassName $Class @p }
}
# File walker: .NET DirectoryInfo (fast, PS 2.0 safe), skips reparse points and $PruneRx folders,
# counts access/path errors in $FsErr instead of flooding $Error / errors.log.
$script:FsErr = @{}; $script:FsErrSample = @{}; $script:Pruned = @{}
function Add-FsErr($rec, [string]$dir) {
  $ex = $rec.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
  $t = $ex.GetType().Name
  if ($script:FsErr.ContainsKey($t)) { $script:FsErr[$t]++ } else { $script:FsErr[$t] = 1; $script:FsErrSample[$t] = @() }
  if ($script:FsErrSample[$t].Count -lt 5) { $script:FsErrSample[$t] += $dir }
}
function Get-Files([string]$Path, [int]$MaxDepth = 100) {
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
  $e0 = $Error.Count
  $stack = New-Object System.Collections.Stack
  $stack.Push(@((New-Object IO.DirectoryInfo $Path), 0))
  while ($stack.Count -gt 0) {
    $item = $stack.Pop(); $di = $item[0]; $depth = $item[1]
    try { foreach ($f in $di.GetFiles()) { $f } } catch { Add-FsErr $_ $di.FullName }
    if ($depth -ge $MaxDepth) { continue }
    $subs = @(); try { $subs = $di.GetDirectories() } catch { Add-FsErr $_ $di.FullName }
    foreach ($s in $subs) {
      if ($s.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
      if ($s.FullName -match $PruneRx) { $script:Pruned[$s.FullName] = 1; continue }
      $stack.Push(@($s, ($depth + 1)))
    }
  }
  # drop the caught file-system exceptions from $Error (already counted in FsErr)
  $new = $Error.Count - $e0
  for ($i = $new - 1; $i -ge 0; $i--) {
    $ex = $Error[$i].Exception; while ($ex -and $ex.InnerException) { $ex = $ex.InnerException }
    if ($ex -is [UnauthorizedAccessException] -or $ex -is [IO.IOException] -or $ex -is [Security.SecurityException]) { $Error.RemoveAt($i) }
  }
}
function Get-FilesDepth([string]$Path, [int]$Depth) { Get-Files $Path $Depth }
function Write-FsErr([string]$Where) {   # summarise and reset file-system error counters
  if ($script:FsErr.Count -eq 0) { return }
  $lines = @("##### file-system access errors during: $Where")
  foreach ($k in $script:FsErr.Keys) {
    $lines += ('{0,6} x {1}   e.g. {2}' -f $script:FsErr[$k], $k, ($script:FsErrSample[$k] -join ' | '))
    Dbg ("fs errors {0}: {1} x {2} (e.g. {3})" -f $Where, $script:FsErr[$k], $k, @($script:FsErrSample[$k])[0])
  }
  $lines | Out-File -FilePath $ErrFile -Append -Encoding UTF8
  $script:FsErr = @{}; $script:FsErrSample = @{}
}
function Get-Sha256([string]$Path) {
  $s = $null
  try {
    $s = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { $alg = New-Object Security.Cryptography.SHA256CryptoServiceProvider } catch { $alg = [Security.Cryptography.SHA256]::Create() }
    ([BitConverter]::ToString($alg.ComputeHash($s))) -replace '-', ''
  } catch { if ($Error.Count) { $Error.RemoveAt(0) }; '' } finally { if ($s) { $s.Close() } }   # locked/in-use files: no hash, no error noise
}
function Get-Sig([string]$Path) {
  try { $g = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop; $subj = ''; if ($g.SignerCertificate) { $subj = $g.SignerCertificate.Subject }; @([string]$g.Status, $subj) } catch { if ($Error.Count) { $Error.RemoveAt(0) }; @('Unknown', '') }
}
function To-Date($v) {
  if ($v -is [datetime]) { return $v }
  if ($v -is [string] -and $v.Length -ge 14) { try { return [Management.ManagementDateTimeConverter]::ToDateTime($v) } catch { } }
  $null
}

# ----------------------------------------------------------------- output helpers
$Findings = New-Object System.Collections.ArrayList
$script:FindSeen = @{}
function Add-Finding([string]$Sev, [string]$Cat, [string]$Detail) {
  $k = "$Sev|$Cat|$Detail"; if ($script:FindSeen.ContainsKey($k)) { return }; $script:FindSeen[$k] = 1   # de-duplicate
  [void]$Findings.Add((Obj 'Severity' $Sev 'Category' $Cat 'Detail' $Detail))
  Dbg "FINDING $Sev | $Cat | $Detail"
  $c = 'Gray'; if ($Sev -eq 'HIGH') { $c = 'Red' } elseif ($Sev -eq 'MEDIUM') { $c = 'Yellow' }
  Write-Host ("  [{0}] {1}: {2}" -f $Sev, $Cat, $Detail) -ForegroundColor $c
}
function Save-Csv($Obj, [string]$Name) {
  $rows = @($Obj | Where-Object { $_ })
  if ($rows.Count -gt 0) { $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir "$Name.csv") }
}
function Step([string]$t) {
  Write-FsErr $script:StepName
  if ($script:Pruned.Count) { foreach ($k in $script:Pruned.Keys) { Dbg "pruned (not scanned): $k" }; $script:Pruned = @{} }
  Flush-Errors
  $now = Get-Date; $sec = [math]::Round(($now - $script:StepStart).TotalSeconds, 1)
  [void]$StepTimes.Add((Obj 'Step' $script:StepName 'Seconds' $sec 'NewFindings' ($Findings.Count - $script:StepFind0)))
  Dbg "END ($sec s, $($Findings.Count - $script:StepFind0) findings)"
  $script:StepName = $t; $script:StepStart = $now; $script:StepFind0 = $Findings.Count
  Write-Host "`n=== $t   [$(Get-Date -Format HH:mm:ss)]" -ForegroundColor Cyan
  Dbg 'BEGIN'
}
function Short([string]$s, [int]$n = 300) { if (-not $s) { return '' }; $s = $s -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }
function Get-EvData($e) {   # EventData + UserData as hashtable, plus 'All' = every value joined (language independent)
  $h = @{}; $all = @()
  try {
    $x = [xml]$e.ToXml()
    # use SelectNodes: the PowerShell XML adapter returns attribute-less <Data> elements as plain strings
    foreach ($d in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
      if ($d) { $v = $d.InnerText; $n = $d.GetAttribute('Name'); if ($n) { $h[$n] = $v }; $all += $v } }
    if ($x.Event.UserData) { foreach ($c in @($x.Event.UserData.FirstChild.ChildNodes)) { if ($c) { $h[$c.LocalName] = $c.InnerText; $all += $c.InnerText } } }
  } catch { }
  $h['All'] = ($all -join ' | ')
  $h
}
function Find-InFile([string]$Path, [string[]]$Patterns) {
  # search ANSI and UTF-16 (strings inside .NET assemblies are UTF-16)
  try { $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return @() }
  if ($fi.Length -gt $MaxContentMB * 1MB -or $fi.Length -eq 0) { return @() }
  try { $b = [IO.File]::ReadAllBytes($Path) } catch { return @() }
  $a = [Text.Encoding]::Default.GetString($b); $u = [Text.Encoding]::Unicode.GetString($b)
  @($Patterns | Where-Object { $a.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $u.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
}
function Read-Text([string]$Path) { try { [IO.File]::ReadAllText($Path) } catch { '' } }
function Test-Private([string]$ip) {
  $ip -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|\[?::1?\]?$|\[?fe80:|\*|-$)'
}
function In([string]$v, [string[]]$set) { $set -contains $v }

# ----------------------------------------------------------------- detection rules
$IocIpRx      = ($IocIp | ForEach-Object { [regex]::Escape($_) }) -join '|'
if (-not $IocIpRx) { $IocIpRx = '^$NOMATCH' }
$SuspCmdRx    = '(?i)(\s[-/]e(c|n|nc|nco|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadFile|DownloadString|Invoke-WebRequest|\biwr\b|\bIEX\b|Invoke-Expression|Net\.WebClient|bitsadmin|certutil.+-urlcache|mshta|regsvr32.+/i:http|rundll32.+javascript|http://\d+\.\d+\.\d+\.\d+|ProgramData\\[^\\]+\.(bat|cmd|ps1|exe|vbs)|comsvcs.+MiniDump|procdump|-ma\s+lsass|reg(\.exe)?\s+save\s+hklm\\(sam|system|security)|ntdsutil|vssadmin.+(create|delete)|wevtutil\s+cl|net1?(\.exe)?\s+user\s+\S+\s+\S+\s+/add|net1?(\.exe)?\s+localgroup\s+\S+\s+\S+\s+/add)'
$DropDirRx    = '(?i)\\(ProgramData|Windows\\Temp|Temp|Tmp|Users\\Public|AppData\\(Local|Roaming)|PerfLogs|\$Recycle\.Bin|inetpub)\\'
$ScriptDropRx = '(?i)\\(ProgramData|Windows\\Temp|Users\\Public|PerfLogs|inetpub|\$Recycle\.Bin|temp|tmp)\\'
$PeExt        = @('.exe', '.dll', '.sys', '.scr', '.msi', '.cpl', '.ocx')
$ScriptExt    = @('.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.jse', '.hta', '.wsf', '.wsh')
$WebExt       = @('.aspx', '.ashx', '.asmx', '.asp', '.asa', '.cer', '.cshtml', '.vbhtml', '.svc', '.soap', '.config', '.php', '.jsp', '.jspx')
$ArchiveExt   = @('.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.cab', '.bak', '.sql', '.mdf', '.ldf', '.bacpac', '.pst', '.kdbx', '.dmp')
$ExfilToolRx  = '(?i)^(rclone|winscp|megacmd|megasync|megatools|filezilla|pscp|psftp|plink|ngrok|chisel|frpc|frps|gost|ligolo|agent|cloudflared|anydesk|teamviewer|rustdesk|screenconnect.*|atera.*|splashtop.*|mimikatz|procdump64?|nanodump|lazagne|sharphound|adfind|netscan|advanced_ip_scanner|7z|7za|7zr|rar|winrar|curl|wget|nc|nc64|ncat|socat|psexec(64)?|paexec)\.exe$'
# "hot" dirs: where droppers put payloads (excludes per-user installed apps under AppData\Local\Programs etc.)
$HotDirRx     = '(?i)\\ProgramData\\([^\\]+\\)?[^\\]+\.(exe|dll|bat|cmd|ps1|vbs)\b|\\(Windows\\Temp|AppData\\Local\\Temp|Users\\Public|PerfLogs|\$Recycle\.Bin|temp|tmp)\\'
$SelfPath     = $MyInvocation.MyCommand.Path
# post-exploitation artefacts published for NemesIIS (CVE-2026-142748) campaigns (Huntress, Field Effect, Recon InfoSec,
# ThreatDefence, Dec 2026): command-output files, probes, droppers, miners, potato tools, persistence names
$KnownBadRx   = '(?i)\\Windows\\Temp\\(o_[a-z0-9]{6}\.txt|KB\d{5,}\.tmp|gp\.exe|svchost\.exe|svc\.exe|p\.ps1|s\.b64|nmx_[0-9a-f]{8}\.txt|hdbnljaf[^\\]*)$|\\zz_probe\.txt$|\\_vti_[0-9a-f]{6}\.aspx$|\\wwwroot\\w[0-9a-f]{8}\.aspx$|\\ProgramData\\netsvc(\\|$)|\\ProgramData\\winsvc\.exe$|\\(nm-helper|netsrv|netsvc|godpotato[^\\]*|finalnimagent|iis2|aghelper_x64|v8agent|avkiller[^\\]*)\.(exe|zip)$|\\EdgeComponentStaging(\\|$)|\\MicrosoftEdgeUpdate\.cmd$|\\[0-9a-f]{8}_svc\.cmd$|\\WinComponent\.lnk$|\\m15\.dll$|\\tesst\.json$|\\config_[a-z]{6}\.tmp$'
$KnownBadTaskRx = '(?i)^\\(WinComponent|WinUpdate|WinWatchdog|MicrosoftEdgeUpdateTask[0-9a-f]{4})$'
# folders never descended into: huge, OS-owned, not a realistic drop location (logged in debug.log as 'pruned')
$PruneRx      = '(?i)^[A-Z]:\\(ProgramData\\Microsoft\\Windows\\Containers|ProgramData\\Docker|Windows\\WinSxS|ProgramData\\Microsoft\\Windows Defender\\Definition Updates|ProgramData\\Package Cache|Windows\\SoftwareDistribution|Windows\\assembly|Windows\\Installer|System Volume Information)$'
# security products (EDR/AV) and their anti-ransomware decoy folders (e.g. Sangfor: C:\!!!xxxx, C:\<U+FF70 x3>xxxx)
$VendorRx     = '(?i)\\(CrowdStrike|Sangfor|SF\\EDR|Sophos|Trend Micro|Symantec|McAfee|Kaspersky Lab|ESET|SentinelOne|Cylance|CarbonBlack|Carbon Black|Cybereason|Palo Alto Networks\\Traps|Bitdefender|Trellix|FireEye)\\|\\(!!!|\uFF70{3})[A-Za-z0-9]{6,}(\\|$)'
$NoiseRx      = '(?i)\\(Windows Defender\\(Definition Updates|Scans|Support|Platform)|Windows Defender Advanced Threat Protection|CrowdStrike|Microsoft\\Windows\\WER\\|Package Cache|Microsoft\\Edge\\|Google\\Chrome\\|INetCache|WinSxS|SoftwareDistribution|Microsoft\\Windows\\Caches|Start Menu|Microsoft\\Office\\|Mozilla\\|Microsoft\\Teams|OneDrive)\\?'

Write-Host "IR triage v$ScriptVersion on $env:COMPUTERNAME | PowerShell $PSv | since $($Since.ToString('yyyy-MM-dd HH:mm')) local ($SinceUtc UTC) | IOC: $($IocIp.Count) IP, $($IocString.Count) strings" -ForegroundColor Green
Write-Host "Output: $OutDir" -ForegroundColor Green
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) { Write-Warning 'Not running as Administrator: Security log, other users and protected folders will be missing. Re-run elevated.' }
if ($DebugLog) {
  Write-Host 'Debug log ON -> debug.log' -ForegroundColor Green
  Dbg "script: $SelfPath version: $ScriptVersion"
  Dbg "params: SinceUtc=$SinceUtc (local $Since) Days=$Days IisLogDays=$IisLogDays MaxIisLogMB=$MaxIisLogMB OutDir=$OutDir AllDrives=$AllDrives SkipUserProfiles=$SkipUserProfiles MaxContentMB=$MaxContentMB"
  Dbg "IOC file: $(if ($IocFile) { $IocFile } else { '(none)' })"
  Dbg "IOC IP: $($IocIp -join ', ')"
  Dbg "IOC strings: $($IocString -join ' ; ')"
  Dbg "PowerShell $($PSVersionTable.PSVersion) CLR $($PSVersionTable.CLRVersion) edition=$($PSVersionTable.PSEdition) 64bitProcess=$([IntPtr]::Size -eq 8) host=$($Host.Name)"
  Dbg "culture=$([Threading.Thread]::CurrentThread.CurrentCulture.Name) ui=$([Threading.Thread]::CurrentThread.CurrentUICulture.Name) TZ=$([TimeZoneInfo]::Local.Id) utcOffset=$([TimeZoneInfo]::Local.GetUtcOffset((Get-Date)))"
  Dbg "admin=$IsAdmin user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) langMode=$($ExecutionContext.SessionState.LanguageMode)"
  Dbg "cmdlets: Get-WmiObject=$HasWmiCmd Get-NetTCPConnection=$([bool](Get-Command Get-NetTCPConnection -EA SilentlyContinue)) Get-DnsClientCache=$([bool](Get-Command Get-DnsClientCache -EA SilentlyContinue)) Compress-Archive=$([bool](Get-Command Compress-Archive -EA SilentlyContinue))"
  try { Dbg "execution policy: $((Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }) -join ' ')" } catch { }
  $sblK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; $pclK = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
  $sblV = 'not configured'; if (Test-Path $sblK) { $sblV = (Get-ItemProperty $sblK).EnableScriptBlockLogging }
  $pclV = 'not configured'; if (Test-Path $pclK) { $pclV = (Get-ItemProperty $pclK).ProcessCreationIncludeCmdLine_Enabled }
  Dbg "logging policy: ScriptBlockLogging=$sblV  4688 include command line=$pclV"
  foreach ($dv in @(Get-Wmi Win32_LogicalDisk 'DriveType=3')) { Dbg ("disk {0} size={1:N0}GB free={2:N0}GB fs={3}" -f $dv.DeviceID, ($dv.Size / 1GB), ($dv.FreeSpace / 1GB), $dv.FileSystem) }
}
# audit policy tells whether 4688/logon events can exist at all
if ($IsAdmin) {
  try { $ap = @(& auditpol.exe /get /category:* 2>$null); $ap | Out-File (Join-Path $OutDir 'auditpol.txt') -Encoding UTF8
        foreach ($l in $ap) { if ($l -match '(?i)Process Creation|Logon|Other Object Access|Security State Change|User Account Management|Security Group Management') { Dbg "auditpol: $($l.Trim())" } } } catch { }
} else { Dbg 'auditpol skipped (needs Administrator)' }

# ----------------------------------------------------------------- 1. host info
Step '1. Host info'
$os = @(Get-Wmi Win32_OperatingSystem)[0]
$cs = @(Get-Wmi Win32_ComputerSystem)[0]
$ips = @(Get-Wmi Win32_NetworkAdapterConfiguration 'IPEnabled=True' | ForEach-Object { $_.IPAddress } | Where-Object { $_ -and $_ -notmatch ':' })
$IsDC = ($cs.DomainRole -ge 4)
$hf = @(Get-HotFix | Sort-Object { To-Date $_.InstalledOn } -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn)
@(
  "Script      : Invoke-IRTriage.ps1 version: $ScriptVersion"
  "Host        : $env:COMPUTERNAME  (domain: $($cs.Domain), role: $($cs.DomainRole))"
  "OS          : $($os.Caption) $($os.Version) build $($os.BuildNumber) $($os.OSArchitecture)"
  "Last boot   : $(To-Date $os.LastBootUpTime)"
  "Now (local) : $(Get-Date)   TZ: $([TimeZoneInfo]::Local.Id)"
  "PowerShell  : $($PSVersionTable.PSVersion)   Admin: $IsAdmin"
  "Window      : since $Since local / $SinceUtc UTC"
  "IPv4        : $($ips -join ', ')"
  ".NET 4 rel. : $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release)"
  ''
  'Latest hotfixes:'
  ($hf | Format-Table -AutoSize | Out-String)
) | Out-File (Join-Path $OutDir 'hostinfo.txt') -Encoding UTF8

# vulnerability / exposure status for the Dec 2026 IIS bugs
$vuln = @()
$hasIis = Test-Path "$env:windir\System32\inetsrv\config\applicationHost.config"
$boot = To-Date $os.LastBootUpTime
# NemesIIS (CVE-2026-142748): fixed System.Web.dll builds per .NET Framework line
$swDll = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"; if (-not (Test-Path $swDll)) { $swDll = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" }
if (Test-Path $swDll) {
  $sfi = Get-Item $swDll; $svi = $sfi.VersionInfo
  $sv = New-Object Version($svi.FileMajorPart, $svi.FileMinorPart, $svi.FileBuildPart, $svi.FilePrivatePart)
  $need = $null
  if ($sv.Major -eq 4 -and $sv.Minor -le 7) { $need = New-Object Version('4.7.4152.0') }
  elseif ($sv.Major -eq 4 -and $sv.Minor -eq 8 -and $sv.Build -lt 9000) { $need = New-Object Version('4.8.4813.0') }
  elseif ($sv.Major -eq 4 -and $sv.Minor -eq 8 -and $sv.Build -lt 10000) { $need = New-Object Version('4.8.9366.0') }
  elseif ($sv.Major -eq 4 -and $sv.Minor -eq 8) { $need = New-Object Version('4.8.10011.0') }
  $patched = ($need -and $sv -ge $need)
  $pending = ($boot -and $sfi.LastWriteTime -gt $boot)
  $vuln += "NemesIIS CVE-2026-142748 : System.Web.dll $sv (fixed >= $need) patched=$patched  file time $($sfi.LastWriteTime)  last boot $boot  restart pending=$pending"
  if ($hasIis -and -not $patched) { Add-Finding 'HIGH' 'NemesIIS CVE-2026-142748 not patched' "System.Web.dll $sv < $need - install the Dec 2026 .NET Framework update and restart" }
  elseif ($hasIis -and $pending) { Add-Finding 'HIGH' 'NemesIIS patch needs restart' "System.Web.dll $sv updated $($sfi.LastWriteTime) after last boot $boot - restart the server" }
}
# iis2bleed (CVE-2026-145705, HTTP.sys over HTTP/2 or HTTP/3): fixed build revision (UBR) per OS build
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$bld = [int]$cv.CurrentBuildNumber; $ubr = [int]$cv.UBR; $isServer = ($os.ProductType -ne 1)
# minimum fixed UBR per build (hotpatch builds included); Server 2016 (14393) is not affected
$fixMap = @{ 26200 = 10185; 26300 = 10185; 28000 = 3779; 20348 = 6016; 17763 = 9623; 19044 = 7940; 19045 = 7940 }
$fixUbr = $null
if ($bld -eq 26100) { if ($isServer) { $fixUbr = 33917 } else { $fixUbr = 10185 } }
elseif ($fixMap.ContainsKey($bld)) { $fixUbr = $fixMap[$bld] }
$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2off = ([string]$hp.EnableHttp2Tls -eq '0') -and ([string]$hp.EnableHttp2Cleartext -eq '0')
$h3on = ([string]$hp.EnableHttp3 -eq '1')
$httpsys = (Get-Item "$env:windir\System32\drivers\http.sys").VersionInfo.FileVersion
if ($fixUbr) {
  $h2patched = ($ubr -ge $fixUbr)
  $vuln += "iis2bleed CVE-2026-145705 : OS build $bld.$ubr (fixed >= $bld.$fixUbr) patched=$h2patched  HTTP/2 disabled=$h2off  HTTP/3 enabled=$h3on  http.sys $httpsys"
  if ($hasIis -and -not $h2patched -and -not ($h2off -and -not $h3on)) { Add-Finding 'HIGH' 'iis2bleed CVE-2026-145705 not patched' "OS build $bld.$ubr < $bld.$fixUbr and HTTP/2 or HTTP/3 enabled - patch, or disable HTTP/2+HTTP/3, then rotate machineKey / web.config secrets" }
} else { $vuln += "iis2bleed CVE-2026-145705 : OS build $bld.$ubr not in the affected list (e.g. Server 2016 / 2012)  HTTP/2 disabled=$h2off  HTTP/3 enabled=$h3on  http.sys $httpsys" }
$ag = @(); if (Test-Path 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys') { $ag = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys') }
$vuln += "ASP.NET AutoGenKeys subkeys (per app-pool machine keys, targeted by NemesIIS key theft): $($ag.Count)"
$vuln += "8.3 short names (iis2bleed web.config route): $((& fsutil.exe 8dot3name query $env:SystemDrive 2>$null) -join ' ')"
@('', 'Vulnerability / exposure status:') + $vuln | Out-File (Join-Path $OutDir 'hostinfo.txt') -Append -Encoding UTF8
foreach ($l in $vuln) { Dbg "vuln: $l" }

# ----------------------------------------------------------------- 2. IIS config, web roots, modules
Step '2. IIS configuration'
$WebRoots = @(); $IisLogDirs = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles") + $IisLogDir
$appHost = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (Test-Path $appHost) {
  $ah = Get-Item $appHost
  if ($ah.LastWriteTime -ge $Since) { Add-Finding 'MEDIUM' 'IIS config' "applicationHost.config modified $($ah.LastWriteTime) (check for new modules/handlers/virtual dirs)" }
  $cfg = [xml](Read-Text $appHost)
  Dbg "applicationHost.config: size=$($ah.Length) modified=$($ah.LastWriteTime) parsed=$([bool]$cfg)"
  foreach ($vd in @($cfg.SelectNodes('//sites/site/application/virtualDirectory'))) {
    $p = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
    $site = $vd.ParentNode.ParentNode.GetAttribute('name'); $app = $vd.ParentNode.GetAttribute('path')
    Dbg "vdir site='$site' app='$app' vpath='$($vd.GetAttribute('path'))' -> '$p' exists=$(Test-Path -LiteralPath $p)"
    if ($p -and -not ($WebRoots -contains $p)) { $WebRoots += $p }
  }
  foreach ($lf in @($cfg.SelectNodes('//logFile[@directory]'))) { $IisLogDirs += [Environment]::ExpandEnvironmentVariables($lf.GetAttribute('directory')) }
  foreach ($ld in ($IisLogDirs | Select-Object -Unique)) { Dbg "IIS log dir candidate: $ld exists=$(Test-Path -LiteralPath $ld)" }
  foreach ($ap in @($cfg.SelectNodes('//applicationPools/add'))) { $pm = $ap.SelectSingleNode('processModel'); $idt = ''; if ($pm) { $idt = $pm.GetAttribute('identityType') + ' ' + $pm.GetAttribute('userName') }; Dbg "app pool '$($ap.GetAttribute('name'))' clr=$($ap.GetAttribute('managedRuntimeVersion')) identity=$idt" }
  $mods = @(foreach ($m in @($cfg.SelectNodes('//globalModules/add'))) {
    $img = [Environment]::ExpandEnvironmentVariables($m.GetAttribute('image'))
    $sig = Get-Sig $img; $mod = $null; $it = Get-Item -LiteralPath $img; if ($it) { $mod = $it.LastWriteTime }
    $o = Obj 'Name' $m.GetAttribute('name') 'Image' $img 'SigStatus' $sig[0] 'Signer' $sig[1] 'Modified' $mod
    Dbg "global module '$($o.Name)' sig=$($sig[0]) modified=$mod signer=$($sig[1]) image=$img"
    if ($img -notmatch '(?i)\\inetsrv\\|\\Microsoft\.NET\\|IIS Express|\\IIS\\|\\Microsoft Web Deploy|\\IIS Advanced Logging' -or $sig[0] -ne 'Valid' -or $mod -ge $Since) {
      # changed in the window or outside Program Files = HIGH; old unsigned third-party module (e.g. iisnode) = MEDIUM
      $sev = 'HIGH'; if ($mod -and $mod -lt $Since -and $img -match '(?i)^[A-Z]:\\Program Files') { $sev = 'MEDIUM' }
      Add-Finding $sev 'IIS native module' "$($o.Name) -> $img (sig=$($sig[0]), modified $mod) - IIS module backdoors are a known persistence" }
    $o })
  Save-Csv $mods 'iis_global_modules'
  Save-Csv @(foreach ($s in @($cfg.SelectNodes('//sites/site'))) {
    $b = @(foreach ($x in @($s.SelectNodes('bindings/binding'))) { $x.GetAttribute('protocol') + ' ' + $x.GetAttribute('bindingInformation') }) -join '; '
    Obj 'Site' $s.GetAttribute('name') 'Id' $s.GetAttribute('id') 'Bindings' $b }) 'iis_sites'
} else { Write-Host '  IIS not installed on this host - web checks skipped' }
$WebRoots | Out-File (Join-Path $OutDir 'iis_webroots.txt') -Encoding UTF8
if ($WebRoots.Count) { Write-Host "  web roots: $($WebRoots -join ' | ')" }

# ----------------------------------------------------------------- 3. webshell scan
Step '3. Webshell scan in web roots'
$StrongRx = '(?i)WScript\.Shell|Shell\.Application|ProcessStartInfo|Process\.Start\s*\(|cmd\.exe|/c\s+whoami|xp_cmdshell|Assembly\.Load\s*\(|antsword|chopper|NEMESIIS|eval\s*\(\s*Request|Execute\s*\(\s*Request|System\.Reflection\.Assembly|passthru\s*\(|shell_exec\s*\(|Runtime\.getRuntime\(\)\.exec'
$WeakRx   = '(?i)FromBase64String|Request\.Form\s*\[|Request\s*\[\s*"[a-z0-9_]{1,3}"\s*\]|Request\.Item|RijndaelManaged|AesManaged|CreateObject\s*\(|Server\.CreateObject|File\.WriteAll|SaveAs\s*\(|HttpPostedFile|base64_decode|\$_(POST|REQUEST)\['
$web = @(foreach ($r in $WebRoots) {
  $t0 = Get-Date; $rf = @(Get-Files $r); $wf = @($rf | Where-Object { $WebExt -contains $_.Extension.ToLower() })
  Dbg ("web root '{0}': files={1} webScripts={2} newInWindow={3} ({4:N1}s list)" -f $r, $rf.Count, $wf.Count, @($rf | Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since }).Count, ((Get-Date) - $t0).TotalSeconds)
  foreach ($x in @($rf | Where-Object { ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since) } | Select-Object -First 30)) { Dbg "  changed in window: $($x.FullName) ($($x.Length) bytes, created $($x.CreationTime), modified $($x.LastWriteTime))" }
  foreach ($f in $wf) {
    $txt = ''; if ($f.Length -lt $MaxContentMB * 1MB) { $txt = Read-Text $f.FullName } else { Dbg "  skipped content (> $MaxContentMB MB): $($f.FullName)" }
    $strong = (@([regex]::Matches($txt, $StrongRx) | ForEach-Object { $_.Value }) | Select-Object -Unique) -join ','
    $weak   = (@([regex]::Matches($txt, $WeakRx)   | ForEach-Object { $_.Value }) | Select-Object -Unique) -join ','
    $new    = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
    if ($weak -and -not $strong -and -not $new) { Dbg "  weak-only, not flagged: $($f.FullName) [$weak]" }
    # explicit keys are what NemesIIS key theft / iis2bleed leaks target: rotate them if the host was exposed
    if ($f.Extension -eq '.config' -and $txt -match '(?i)<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-F]{16,}') { Add-Finding 'MEDIUM' 'Explicit machineKey in config' "$($f.FullName) - rotate if this host was exposed to CVE-2026-142748 / CVE-2026-145705" }
    if ($strong) { Add-Finding 'HIGH' 'Webshell?' "$($f.FullName) [$strong] created $($f.CreationTime) modified $($f.LastWriteTime)" }
    elseif ($new -and $f.Extension -ne '.config') { Add-Finding 'HIGH' 'New web script' "$($f.FullName) created $($f.CreationTime) modified $($f.LastWriteTime) [$weak]" }
    elseif ($new) { Add-Finding 'MEDIUM' 'web.config changed' "$($f.FullName) modified $($f.LastWriteTime) (check for added handlers/modules)" }
    Obj 'Path' $f.FullName 'Size' $f.Length 'Created' $f.CreationTime 'Modified' $f.LastWriteTime 'NewInWindow' $new 'Strong' $strong 'Weak' $weak 'SHA256' (Get-Sha256 $f.FullName)
  } })
Save-Csv $web 'webroot_scripts'
$aspc = @("$env:SystemDrive\inetpub\wwwroot\aspnet_client") + @($WebRoots | ForEach-Object { Join-Path $_ 'aspnet_client' })
foreach ($d in ($aspc | Select-Object -Unique)) {
  foreach ($f in @(Get-Files $d | Where-Object { $_.Extension -ne '.js' })) { Add-Finding 'HIGH' 'aspnet_client' "$($f.FullName) created $($f.CreationTime) - this folder should only contain .js files" }
}

# ----------------------------------------------------------------- 4. ASP.NET compilation cache
Step '4. Temporary ASP.NET Files'
# markers of code injected into dynamically compiled pages (NemesIIS-style path compilation, webshell bodies)
$TmpPatterns = $IocString + @('WScript.Shell', 'WinSxS', 'Shared Sub New', 'aspnet_webadmin', 'ProcessStartInfo', 'cmd.exe /c', 'Shell.Application')
$asp = @(foreach ($t in @(Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Force | Where-Object { $_.PSIsContainer })) {
  $tf = @(Get-Files $t.FullName); $tw = @($tf | Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since })
  Dbg "temp asp.net '$($t.FullName)': files=$($tf.Count) inWindow=$($tw.Count)"
  foreach ($f in $tw) {
    $hit = (Find-InFile $f.FullName $TmpPatterns) -join ','
    if ($hit) { Add-Finding 'HIGH' 'Compiled payload' "$($f.FullName) [$hit] created $($f.CreationTime) - preserve as evidence" }
    Obj 'Path' $f.FullName 'Size' $f.Length 'Created' $f.CreationTime 'Modified' $f.LastWriteTime 'Hits' $hit
  } })
Save-Csv $asp 'temp_aspnet_files'

# ----------------------------------------------------------------- 5. new / modified files
Step '5. Files created/modified in the window'
$fixed = @(Get-Wmi Win32_LogicalDisk 'DriveType=3' | ForEach-Object { $_.DeviceID })
$ScanDirs = @("$env:ProgramData", "$env:windir\Temp", "$env:SystemDrive\Users", "$env:SystemDrive\temp", "$env:SystemDrive\tmp",
              "$env:SystemDrive\PerfLogs", "$env:SystemDrive\inetpub", "$env:SystemDrive\`$Recycle.Bin", "$env:windir\System32\Tasks",
              "$env:windir\Tasks", "$env:windir\System32\inetsrv", "$env:windir\SysWOW64\inetsrv", "$env:windir\ServiceProfiles") + $WebRoots
if ($AllDrives) { $ScanDirs = @($fixed | ForEach-Object { "$_\" }) }
else {
  foreach ($dv in $fixed) {   # top-level folders created on any fixed drive in the window
    foreach ($d in @(Get-ChildItem "$dv\" -Force | Where-Object { $_.PSIsContainer -and $_.CreationTime -ge $Since })) {
      if ($d.FullName -eq $OutDir -or ($SelfPath -and $d.FullName -eq (Split-Path $SelfPath))) { Dbg "new top-level folder is this tool's own: $($d.FullName)"; continue }
      if ($d.FullName -match $VendorRx) { Dbg "new top-level folder skipped (security product / decoy): $($d.FullName)"; continue }
      Add-Finding 'MEDIUM' 'New top-level folder' "$($d.FullName) created $($d.CreationTime)"; $ScanDirs += $d.FullName }
  }
}
if ($SkipUserProfiles) { $ScanDirs = @($ScanDirs | Where-Object { $_ -ne "$env:SystemDrive\Users" }) }
$ScanDirs = @($ScanDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
Dbg "scan dirs: $($ScanDirs -join ' | ')"
$files = @(foreach ($dir in $ScanDirs) {
  Write-Host "  scanning $dir"; $t0 = Get-Date
  $all = @(Get-Files $dir)
  $win = @($all | Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since })
  $noise = @($win | Where-Object { $_.FullName -match $NoiseRx -or $_.FullName -match $VendorRx })
  Dbg ("scan '{0}': total={1} inWindow={2} noiseExcluded={3} ({4:N1}s)" -f $dir, $all.Count, $win.Count, $noise.Count, ((Get-Date) - $t0).TotalSeconds)
  foreach ($n in @($noise | Group-Object { Split-Path $_.FullName } | Sort-Object Count -Descending | Select-Object -First 10)) { Dbg "  noise-excluded: $($n.Count) files in $($n.Name)" }
  $win | Where-Object { $_.FullName -notmatch $NoiseRx -and $_.FullName -notmatch $VendorRx -and $_.FullName -ne $SelfPath -and -not $_.FullName.StartsWith($OutDir) }
})
$files = @($files | Sort-Object FullName -Unique)
if ($DebugLog) {
  Dbg "files to evaluate: $($files.Count)"
  foreach ($g in @($files | Group-Object { $_.Extension.ToLower() } | Sort-Object Count -Descending | Select-Object -First 20)) { Dbg "  ext '$($g.Name)': $($g.Count)" }
  foreach ($g in @($files | Group-Object { Split-Path $_.FullName } | Sort-Object Count -Descending | Select-Object -First 25)) { Dbg "  busiest dir: $($g.Count) files in $($g.Name)" }
}
$fileRows = @(foreach ($f in $files) {
  $ext = $f.Extension.ToLower(); $hash = ''; $sig = @('', ''); $flag = @()
  $isPE = $PeExt -contains $ext; $isScript = $ScriptExt -contains $ext
  if ((($isPE -or $isScript -or ($ArchiveExt -contains $ext) -or ($WebExt -contains $ext)) -and $f.Length -lt 300MB) -or ($IocHashes.Count -and $f.Length -lt 20MB -and $f.FullName -match $DropDirRx)) { $hash = Get-Sha256 $f.FullName }   # IOC-hash check of other types only in drop dirs (speed)
  if ($isPE) { $sig = Get-Sig $f.FullName }
  if ($isPE -and $f.FullName -match $DropDirRx -and $sig[0] -ne 'Valid') { $flag += 'UNSIGNED_PE_IN_DROP_DIR' }
  if ($isScript -and $f.FullName -match $ScriptDropRx) { $flag += 'SCRIPT_IN_DROP_DIR' }
  if ($ArchiveExt -contains $ext) { $flag += 'ARCHIVE_OR_DUMP' }
  if ($f.Length -ge 100MB) { $flag += 'LARGE' }
  if ($f.Name -match $ExfilToolRx) { $flag += 'TOOL_NAME' }
  if ($f.Name -match '(?i)^(.*lsass.*|sam(\.hiv|\.save|\.bak)?|system(\.hiv|\.save)|security(\.hiv|\.save)|ntds\.dit)$' -and $f.FullName -notmatch '(?i)\\System32\\config\\') { $flag += 'CREDENTIAL_DUMP' }
  if ($IocString -contains $f.Name) { $flag += 'IOC_NAME' }
  if ($hash -and $IocHashes -contains $hash.ToLower()) { $flag += 'IOC_HASH' }
  if ($f.FullName -match $KnownBadRx) { $flag += 'KNOWN_BAD_NAME' }
  $ioc = ''
  if ($isPE -or $isScript -or ($WebExt -contains $ext)) { $ioc = (Find-InFile $f.FullName ($IocString + $IocIp)) -join ','; if ($ioc) { $flag += 'IOC_CONTENT' } }
  $fl = $flag -join ';'
  if ($fl) { Dbg "file flags=[$fl] sig=$($sig[0]) ioc=[$ioc] size=$($f.Length) $($f.FullName)" }
  if ($fl -match 'IOC_CONTENT|IOC_NAME|IOC_HASH|KNOWN_BAD_NAME|CREDENTIAL_DUMP') { Add-Finding 'HIGH' 'File' "$($f.FullName) [$fl] $ioc created $($f.CreationTime)" }
  elseif ($fl -match 'UNSIGNED_PE_IN_DROP_DIR') { Add-Finding 'HIGH' 'Unsigned exe/dll in drop dir' "$($f.FullName) created $($f.CreationTime) sig=$($sig[0])" }
  elseif ($fl -match 'SCRIPT_IN_DROP_DIR') { Add-Finding 'HIGH' 'Script in drop dir' "$($f.FullName) created $($f.CreationTime)" }
  elseif ($fl -match 'ARCHIVE_OR_DUMP' -and $f.CreationTime -ge $Since -and $f.Length -gt 0 -and $f.FullName -notmatch '(?i)\\Users\\[^\\]+\\(Downloads|Documents|Desktop)\\|\\Windows\\(Logs|Minidump)\\|\\WER\\|\\IR_Triage_|\.inCaseOfCorruption\.bak$') {
    # real archives, or DB/backup/dump files of 1 MB+ = HIGH; small .bak/.sql/.dmp = MEDIUM
    $sev = 'MEDIUM'; if ((In $ext @('.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.cab')) -or $f.Length -ge 1MB) { $sev = 'HIGH' }
    Add-Finding $sev 'Possible data staging' "$($f.FullName) size=$([math]::Round($f.Length / 1MB, 1))MB created $($f.CreationTime)" }
  elseif ($fl -match 'LARGE' -and $f.CreationTime -ge $Since) { Add-Finding 'MEDIUM' 'Large new file' "$($f.FullName) size=$([math]::Round($f.Length / 1MB, 1))MB created $($f.CreationTime)" }
  elseif ($fl -match 'TOOL_NAME') { Add-Finding 'MEDIUM' 'Tool on disk' "$($f.FullName) created $($f.CreationTime)" }
  Obj 'Path' $f.FullName 'Size' $f.Length 'Created' $f.CreationTime 'Modified' $f.LastWriteTime 'Accessed' $f.LastAccessTime 'Ext' $ext 'Flags' $fl 'SigStatus' $sig[0] 'Signer' $sig[1] 'IocHits' $ioc 'SHA256' $hash
})
Save-Csv $fileRows 'files_new_or_modified'
Write-Host "  $($fileRows.Count) files changed in window (files_new_or_modified.csv)"

# remote-access / exfil tools present on disk (any date)
$toolDirs = @("$env:ProgramData", "$env:SystemDrive\Users", "$env:windir\Temp", "$env:SystemDrive\temp", "${env:ProgramFiles}", "${env:ProgramFiles(x86)}") +
            @($fixed | Where-Object { $_ -ne $env:SystemDrive } | ForEach-Object { "$_\" })
# depth-limited so large data drives do not stall the run (use -AllDrives for the full new-file scan)
$toolHits = @(foreach ($d in ($toolDirs | Where-Object { $_ } | Select-Object -Unique)) {
  $t0 = Get-Date; $h = @(Get-FilesDepth $d 4 | Where-Object { $_.Name -match $ExfilToolRx })
  Dbg ("tool search '{0}' (depth 4): {1} hits ({2:N1}s)" -f $d, $h.Count, ((Get-Date) - $t0).TotalSeconds)
  foreach ($x in $h) { Dbg "  tool: $($x.FullName) created $($x.CreationTime)" }
  $h })
Save-Csv @($toolHits | Select-Object FullName, Length, CreationTime, LastWriteTime) 'tools_on_disk'
foreach ($t in $toolHits) { if ($t.CreationTime -ge $Since) { Add-Finding 'HIGH' 'Tool dropped in window' "$($t.FullName) created $($t.CreationTime)" } }

# known NemesIIS-campaign artefacts in their usual locations, regardless of date (the window may start too late)
$badDirs = @(@("$env:windir\Temp", 1), @("$env:ProgramData", 2), @("$env:SystemDrive\Users\Public", 2), @("$env:SystemDrive\inetpub", 6),
             @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup", 0)) + @($WebRoots | ForEach-Object { ,@($_, 6) })
$badHits = @(foreach ($bd in $badDirs) { Get-FilesDepth $bd[0] $bd[1] | Where-Object { $_.FullName -match $KnownBadRx -and $_.FullName -notmatch $NoiseRx } })
foreach ($b in @($badHits | Sort-Object FullName -Unique)) { Add-Finding 'HIGH' 'Known campaign artefact' "$($b.FullName) created $($b.CreationTime) size=$($b.Length) sha256=$(Get-Sha256 $b.FullName)" }
Dbg "known-artefact sweep: $($badHits.Count) hits"

# ----------------------------------------------------------------- 6. persistence
Step '6. Persistence'
# 6a scheduled tasks: parse the task XML files directly (works on every Windows version)
$taskRoot = "$env:windir\System32\Tasks"
$tasks = @(foreach ($f in @(Get-Files $taskRoot)) {
  $x = $null; try { $x = [xml](Read-Text $f.FullName) } catch { }
  if (-not $x -or -not $x.Task) { continue }
  $acts = @(); foreach ($ex in @($x.Task.Actions.Exec)) { if ($ex) { $acts += ("$($ex.Command) $($ex.Arguments)").Trim() } }
  foreach ($co in @($x.Task.Actions.ComHandler)) { if ($co) { $acts += "COM $($co.ClassId)" } }
  $act = $acts -join ' || '
  $name = $f.FullName.Substring($taskRoot.Length)
  $runAs = ''; try { $runAs = $x.Task.Principals.Principal.UserId } catch { }
  $o = Obj 'Task' $name 'Author' $x.Task.RegistrationInfo.Author 'Registered' $x.Task.RegistrationInfo.Date 'RunAs' $runAs 'FileCreated' $f.CreationTime 'FileModified' $f.LastWriteTime 'Action' $act
  $susp = ($act -notmatch $NoiseRx) -and (($act -match $SuspCmdRx) -or ($act -match $HotDirRx) -or ($act -match '(?i)powershell.+-w(indowstyle)?\s+hidden'))
  if ($name -notmatch '^\\Microsoft\\') { Dbg "task (non-Microsoft) $name runAs=$runAs author=$($x.Task.RegistrationInfo.Author) modified=$($f.LastWriteTime) susp=$susp action=$(Short $act 250)" }
  if ($name -match $KnownBadTaskRx -or $act -match $KnownBadRx) { Add-Finding 'HIGH' 'Scheduled task (known campaign name)' "$name -> $(Short $act 200) (file modified $($f.LastWriteTime))" }
  $trusted = ($act -match '(?i)^"?(%windir%|%systemroot%|[A-Z]:\\Windows)\\|^"?([A-Z]:\\Program Files|%ProgramFiles)') -and -not $susp
  if (($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since) -and $name -notmatch '^\\Microsoft\\') {
    # a task changed in the window: HIGH unless its action is a binary under Windows / Program Files (agents re-register at boot)
    $sev = 'HIGH'; if ($trusted) { $sev = 'MEDIUM' }
    Add-Finding $sev 'Scheduled task new/changed' "$name -> $(Short $act 200) (file modified $($f.LastWriteTime))" }
  elseif ($susp) { Add-Finding 'MEDIUM' 'Scheduled task risky action (unchanged in window)' "$name -> $(Short $act 200) (file modified $($f.LastWriteTime))" }
  $o
})
Save-Csv $tasks 'scheduled_tasks'
Dbg "scheduled tasks parsed: $($tasks.Count) (task files: $(@(Get-Files $taskRoot).Count))"

# 6b services
$svcs = @(foreach ($s in @(Get-Wmi Win32_Service)) {
  if ($s.PathName -match $NoiseRx) { Dbg "service skipped by NoiseRx: $($s.Name) $($s.PathName)" }
  elseif ($s.PathName -notmatch '(?i)^"?[A-Z]:\\Windows\\|^"?[A-Z]:\\Program Files|^\\SystemRoot\\|^System32\\|^\\\?\?\\') { Dbg "service outside Windows/Program Files: $($s.Name) [$($s.StartMode)/$($s.State)] $($s.PathName)" }
  if ($s.PathName -notmatch $NoiseRx -and ($s.PathName -match $SuspCmdRx -or $s.PathName -match '(?i)(powershell|cmd(\.exe)?\s+/c|mshta|rundll32\.exe\s+[^,]*\\(Temp|ProgramData|Users)\\|regsvr32|wscript|cscript)' -or $s.PathName -match $HotDirRx)) {
    Add-Finding 'HIGH' 'Service suspicious path' "$($s.Name): $(Short $s.PathName 200)" }
  Obj 'Name' $s.Name 'Display' $s.DisplayName 'State' $s.State 'Start' $s.StartMode 'Account' $s.StartName 'Path' $s.PathName
})
Save-Csv $svcs 'services'

# 6c autorun registry (HKLM + every loaded user hive)
$runKeys = @('SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
             'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
$roots = @('HKLM:') + @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-(18|21-[\d-]+)$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
$auto = @(foreach ($r in $roots) { foreach ($k in $runKeys) {
  $p = $null; if (Test-Path -Path "$r\$k") { $p = Get-ItemProperty -Path "$r\$k" }
  if ($p) { foreach ($pr in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
    $v = [string]$pr.Value
    Dbg "autorun $r\$k\$($pr.Name) = $(Short $v 250)"
    if ($v -match $SuspCmdRx -or $v -match $HotDirRx -or $v -match '(?i)(powershell|mshta|wscript|cscript|cmd(\.exe)?\s+/c)') { Add-Finding 'HIGH' 'Run key' "$r\$k\$($pr.Name) = $(Short $v 200)" }
    Obj 'Key' "$r\$k" 'Name' $pr.Name 'Value' $v } } } })
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Userinit -and $wl.Userinit -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Add-Finding 'HIGH' 'Winlogon' "Userinit = $($wl.Userinit)" }
if ($wl.Shell -and $wl.Shell -notmatch '^(?i)explorer\.exe$') { Add-Finding 'HIGH' 'Winlogon' "Shell = $($wl.Shell)" }
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
  $dbg = (Get-ItemProperty $k.PSPath).Debugger
  if ($dbg) { Add-Finding 'HIGH' 'IFEO debugger' "$($k.PSChildName) -> $dbg"; $auto += Obj 'Key' $k.Name 'Name' 'Debugger' 'Value' $dbg }
}
$appinit = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows').AppInit_DLLs
if ($appinit) { Add-Finding 'HIGH' 'AppInit_DLLs' $appinit }
foreach ($a1 in $auto) { if ($a1.Name -eq 'WinComponent' -or [string]$a1.Value -match $KnownBadRx) { Add-Finding 'HIGH' 'Autorun (known campaign name)' "$($a1.Key)\$($a1.Name) = $(Short $a1.Value 200)" } }
Save-Csv $auto 'autoruns_registry'

# 6c2 Defender exclusions (attackers add them before dropping miners, e.g. C:\ProgramData\netsvc)
$excl = @(foreach ($kind in @('Paths', 'Processes', 'Extensions', 'IpAddresses')) {
  foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions')) {
    $k = "$root\$kind"
    if (Test-Path $k) { $p = Get-ItemProperty $k; if ($p) { foreach ($pr in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { Obj 'Source' $k 'Type' $kind 'Value' $pr.Name } } }
  } })
foreach ($x1 in $excl) {
  Dbg "Defender exclusion $($x1.Type): $($x1.Value) ($($x1.Source))"
  if ($x1.Value -match $HotDirRx -or $x1.Value -match $KnownBadRx -or $x1.Value -match '(?i)^[A-Z]:\\?$|\\inetpub|\\Users\\Public|\\ProgramData\\[^\\]+\\?$') { Add-Finding 'HIGH' 'Defender exclusion (risky)' "$($x1.Type): $($x1.Value)" }
}
Save-Csv $excl 'defender_exclusions'
if (-not $excl.Count) { Dbg 'Defender exclusions: none readable (none set, or tamper protection hides them)' }
foreach ($d in @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + @(Get-ChildItem "$env:SystemDrive\Users" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })) {
  foreach ($f in @(Get-Files $d | Where-Object { $_.Name -ne 'desktop.ini' })) {
    if ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since) { Add-Finding 'HIGH' 'Startup folder (new)' "$($f.FullName) created $($f.CreationTime)" }
    $auto += Obj 'Key' $d 'Name' $f.Name 'Value' "created $($f.CreationTime)" }
}

# 6d WMI event subscriptions
$wmi = @()
$wmi += @(Get-Wmi __EventFilter '' 'root\subscription' | ForEach-Object { Obj 'Type' 'Filter' 'Name' $_.Name 'Detail' $_.Query })
$wmi += @(Get-Wmi CommandLineEventConsumer '' 'root\subscription' | ForEach-Object { Obj 'Type' 'CmdConsumer' 'Name' $_.Name 'Detail' $_.CommandLineTemplate })
$wmi += @(Get-Wmi ActiveScriptEventConsumer '' 'root\subscription' | ForEach-Object { Obj 'Type' 'ScriptConsumer' 'Name' $_.Name 'Detail' $_.ScriptText })
foreach ($w in $wmi) { Dbg "wmi $($w.Type) '$($w.Name)': $(Short $w.Detail 250)" }
foreach ($w in $wmi) { if ($w.Type -ne 'Filter' -and $w.Name -notmatch '^(SCM Event Log Consumer|BVTConsumer|NTEventLogConsumer)') { Add-Finding 'HIGH' 'WMI persistence' "$($w.Type) $($w.Name): $(Short $w.Detail 200)" } }
Save-Csv $wmi 'wmi_subscriptions'

# 6e local accounts (ADSI works on every version and language)
if ($IsDC) { Write-Host '  Domain controller: local account enumeration skipped (use AD tools)' }
else {
  $comp = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
  $users = @(foreach ($u in @($comp.psbase.Children | Where-Object { $_.psbase.SchemaClassName -eq 'User' })) {
    $flags = 0; try { $flags = [int]$u.UserFlags.Value } catch { }
    $pwSet = $null; try { $age = [int]$u.PasswordAge.Value; if ($age -gt 0) { $pwSet = (Get-Date).AddSeconds(-$age) } } catch { }
    $last = $null; try { $lv = $u.LastLogin.Value; if ($lv -is [datetime]) { $last = $lv } } catch { }   # never-logged-on users return a COM object
    $o = Obj 'Name' ([string]$u.Name.Value) 'Enabled' (-not ($flags -band 2)) 'PasswordLastSet' $pwSet 'LastLogon' $last 'Description' ([string]$u.Description.Value)
    $ageTxt = '?'; try { $ageTxt = [string]$u.PasswordAge.Value } catch { }
    Dbg "user '$($o.Name)' enabled=$($o.Enabled) pwAgeSec=$ageTxt pwSet=$pwSet lastLogon=$last"
    if ($pwSet -and $pwSet -ge $Since) { Add-Finding 'MEDIUM' 'Account' "$($o.Name) password set $pwSet (new account or reset?)" }
    # a password written in the account description is readable by any local user and by an attacker with RCE
    $desc = [string]$o.Description
    if ($desc -and $desc -notmatch '\s' -and $desc.Length -ge 8 -and $desc -match '\d' -and $desc -match '[A-Za-z]' -and $desc -match '[^A-Za-z0-9]') {
      Add-Finding 'HIGH' 'Credential in account description' "account '$($o.Name)' description looks like a password (value not shown) - change it and clear the description" }
    $o })
  Save-Csv $users 'local_users'
  $admGroup = @(Get-Wmi Win32_Group "LocalAccount=True AND SID='S-1-5-32-544'")[0]
  if ($admGroup) {
    $g = [ADSI]"WinNT://$env:COMPUTERNAME/$($admGroup.Name),group"
    $adm = @($g.psbase.Invoke('Members') | ForEach-Object { Obj 'Member' ($_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)) })
    Dbg "admin group '$($admGroup.Name)' members: $(@($adm | ForEach-Object { $_.Member }) -join ', ')"
    Save-Csv $adm 'local_admins'
  }
}

# ----------------------------------------------------------------- 7. live processes and network
Step '7. Processes and network'
$procs = @(Get-Wmi Win32_Process)
$byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
$SigCache = @{}
$pRows = @(foreach ($p in $procs) {
  if ([int]$p.ProcessId -eq $PID) { continue }
  $parent = $byPid[[int]$p.ParentProcessId]; $pn = ''; if ($parent) { $pn = $parent.Name }
  $flagged = $false; $sigS = ''
  if ($pn -eq 'w3wp.exe' -and -not (In $p.Name @('conhost.exe', 'php-cgi.exe', 'dotnet.exe', 'csc.exe', 'vbc.exe', 'cvtres.exe', 'WerFault.exe'))) { Add-Finding 'HIGH' 'Child of w3wp' "$($p.Name) PID $($p.ProcessId): $(Short $p.CommandLine 200)"; $flagged = $true }
  if ($p.CommandLine -match $SuspCmdRx) { Add-Finding 'HIGH' 'Suspicious process' "$($p.Name) PID $($p.ProcessId): $(Short $p.CommandLine 200)"; $flagged = $true }
  elseif ($p.ExecutablePath -match $DropDirRx -and $p.ExecutablePath -notmatch $NoiseRx) {
    if (-not $SigCache.ContainsKey($p.ExecutablePath)) { $SigCache[$p.ExecutablePath] = (Get-Sig $p.ExecutablePath)[0] }
    $sigS = $SigCache[$p.ExecutablePath]
    if ($sigS -ne 'Valid') { Add-Finding 'MEDIUM' 'Unsigned process from drop dir' "$($p.Name) PID $($p.ProcessId): $($p.ExecutablePath)"; $flagged = $true }
    else { Dbg "process in drop dir but signed (not flagged): $($p.Name) $($p.ExecutablePath)" } }
  if ($pn -eq 'w3wp.exe') { Dbg "child of w3wp: $($p.Name) PID $($p.ProcessId) $(Short $p.CommandLine 250)" }
  if ($p.Name -eq 'w3wp.exe') { Dbg "w3wp PID $($p.ProcessId): $(Short $p.CommandLine 250)" }
  $owner = ''   # GetOwner is slow: only for flagged processes
  if ($flagged) { try { if ($HasWmiCmd) { $owner = $p.GetOwner().User } else { $owner = (Invoke-CimMethod -InputObject $p -MethodName GetOwner).User } } catch { } }
  Obj 'PID' $p.ProcessId 'Name' $p.Name 'Path' $p.ExecutablePath 'CommandLine' $p.CommandLine 'PPID' $p.ParentProcessId 'Parent' $pn 'Created' (To-Date $p.CreationDate) 'Owner' $owner 'Signature' $sigS
})
Save-Csv $pRows 'processes'

# TCP connections: Get-NetTCPConnection (2012+) or netstat (every version)
$conns = @()
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
  $conns = @(Get-NetTCPConnection | ForEach-Object { Obj 'State' ([string]$_.State) 'LocalAddress' $_.LocalAddress 'LocalPort' $_.LocalPort 'RemoteAddress' $_.RemoteAddress 'RemotePort' $_.RemotePort 'PID' ([int]$_.OwningProcess) })
} else {
  $conns = @(netstat.exe -ano | ForEach-Object {
    if ($_ -match '^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)\s*$') { Obj 'State' $Matches[5] 'LocalAddress' $Matches[1] 'LocalPort' $Matches[2] 'RemoteAddress' $Matches[3] 'RemotePort' $Matches[4] 'PID' ([int]$Matches[6]) } })
}
foreach ($c in $conns) {
  $pp = $byPid[$c.PID]; $pn = ''; $ppath = ''; if ($pp) { $pn = $pp.Name; $ppath = $pp.ExecutablePath }
  Add-Member -InputObject $c -MemberType NoteProperty -Name Process -Value $pn
  Add-Member -InputObject $c -MemberType NoteProperty -Name Path -Value $ppath
  $ra = ([string]$c.RemoteAddress).Trim('[', ']')
  if ($ra -match "^($IocIpRx)$") { Add-Finding 'HIGH' 'Connection to IOC' "$pn PID $($c.PID) -> $($ra):$($c.RemotePort) $($c.State)" }
  elseif ($c.State -match '(?i)Established|SynSent|SYN_SENT' -and -not (Test-Private $ra) -and (In $pn @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'w3wp.exe', 'wscript.exe', 'cscript.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe'))) {
    Add-Finding 'HIGH' 'Outbound from LOLBin' "$pn PID $($c.PID) -> $($ra):$($c.RemotePort)" }
}
Save-Csv $conns 'tcp_connections'
if ($DebugLog) {
  Dbg "processes: $($procs.Count); tcp source: $(if (Get-Command Get-NetTCPConnection -EA SilentlyContinue) { 'Get-NetTCPConnection' } else { 'netstat' }); connections: $($conns.Count)"
  foreach ($g in @($conns | Group-Object State)) { Dbg "  tcp state $($g.Name): $($g.Count)" }
  foreach ($c in @($conns | Where-Object { $_.State -match '(?i)Established|SynSent|SYN_SENT' -and -not (Test-Private (([string]$_.RemoteAddress).Trim('[', ']'))) })) { Dbg "  external: $($c.Process) PID $($c.PID) $($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) $($c.State)" }
  foreach ($c in @($conns | Where-Object { $_.State -match '(?i)Listen' } | Sort-Object { [int]$_.LocalPort } -Unique)) { Dbg "  listen: $($c.LocalAddress):$($c.LocalPort) $($c.Process)" }
}

# DNS cache
if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
  $dns = @(Get-DnsClientCache | ForEach-Object { Obj 'Entry' $_.Entry 'Data' $_.Data 'Type' $_.Type })
  foreach ($r in $dns) { if ([string]$r.Data -match "^($IocIpRx)$") { Add-Finding 'HIGH' 'DNS cache IOC' "$($r.Entry) -> $($r.Data)" } }
  Save-Csv $dns 'dns_cache'
} else {
  $raw = ipconfig.exe /displaydns; $raw | Out-File (Join-Path $OutDir 'dns_cache.txt') -Encoding UTF8
  if (($raw -join "`n") -match $IocIpRx) { Add-Finding 'HIGH' 'DNS cache IOC' 'IOC IP present in ipconfig /displaydns (see dns_cache.txt)' }
}
Copy-Item "$env:windir\System32\drivers\etc\hosts" (Join-Path $OutDir 'hosts.txt')
& netsh.exe advfirewall show allprofiles | Out-File (Join-Path $OutDir 'firewall_profiles.txt') -Encoding UTF8
$fwDir = "$env:windir\System32\LogFiles\Firewall"
if (-not (Test-Path $fwDir)) { Dbg 'Windows Firewall text log folder not present (firewall logging off)' }
foreach ($fw in @(Get-Files $fwDir 0)) {
  $m = @(Select-String -Path $fw.FullName -Pattern $IocIpRx)
  if ($m.Count) { $m | ForEach-Object { $_.Line } | Out-File (Join-Path $OutDir 'firewall_ioc_lines.txt') -Append -Encoding UTF8; Add-Finding 'HIGH' 'Firewall log IOC' "$($m.Count) lines in $($fw.Name)" }
}

# ----------------------------------------------------------------- 8. execution artifacts
Step '8. Execution artifacts (Prefetch, BAM, PowerShell history)'
$pf = @(Get-ChildItem "$env:windir\Prefetch" -Filter *.pf -Force | Where-Object { $_.LastWriteTime -ge $Since } | Select-Object Name, CreationTime, LastWriteTime)
if (-not $pf.Count) { Write-Host '  Prefetch empty or disabled (normal on Windows Server)' }
foreach ($x in $pf) { if ($x.Name -match '^(POWERSHELL|PWSH|CMD|CERTUTIL|BITSADMIN|MSHTA|RUNDLL32|REGSVR32|WSCRIPT|CSCRIPT|WHOAMI|SYSTEMINFO|NET1?|NLTEST|7Z|RAR|CURL|RCLONE|PROCDUMP|NTDSUTIL|VSSADMIN)\.EXE') { Add-Finding 'MEDIUM' 'Prefetch' "$($x.Name) last run $($x.LastWriteTime)" } }
Save-Csv $pf 'prefetch'
$bamKeys = @(@('HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings') | Where-Object { Test-Path $_ })
if (-not $bamKeys.Count) { Dbg 'BAM not present (Windows older than 10 1709 / Server 2019)' }
$bam = @(foreach ($k in @($bamKeys | ForEach-Object { Get-ChildItem $_ })) {
  $props = Get-ItemProperty $k.PSPath
  foreach ($pr in @($props.PSObject.Properties)) {
    if ($pr.Value -is [byte[]] -and $pr.Value.Length -ge 8) {
      $t = [datetime]::FromFileTime([BitConverter]::ToInt64($pr.Value, 0))
      if ($t -ge $Since) { Obj 'SID' $k.PSChildName 'Program' $pr.Name 'LastRun' $t }
    } } })
foreach ($b in $bam) {
  if ($b.LastRun -ge $script:RunStart.AddMinutes(-3) -and $b.Program -match '(?i)\\(cmd|powershell|conhost)\.exe$') { Dbg "BAM skipped (launcher of this triage run): $($b.Program) $($b.LastRun)"; continue }
  if ($b.Program -match $DropDirRx -or $b.Program -match '(?i)(powershell|cmd|certutil|bitsadmin|mshta|rclone|7z|rar|curl|whoami|systeminfo)\.exe$') { Add-Finding 'MEDIUM' 'BAM execution' "$($b.Program) at $($b.LastRun)" } }
Save-Csv $bam 'bam_recent_exec'
Dbg "prefetch in window: $($pf.Count); BAM entries in window: $($bam.Count)"
foreach ($b in $bam) { Dbg "  BAM $($b.LastRun) $($b.Program)" }
$histDirs = @(Get-ChildItem "$env:SystemDrive\Users" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.FullName }) + @("$env:windir\System32\config\systemprofile") +
            @(Get-ChildItem "$env:windir\ServiceProfiles" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.FullName })
foreach ($hd in $histDirs) {
  $h = "$hd\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
  if (Test-Path -LiteralPath $h) {
    Dbg "PS history found: $h ($((Get-Item -LiteralPath $h).Length) bytes, modified $((Get-Item -LiteralPath $h).LastWriteTime))"
    Copy-Item -LiteralPath $h (Join-Path $OutDir ('pshistory_' + ($hd -replace '[:\\ ]', '_') + '.txt'))
    foreach ($m in @(Select-String -Path $h -Pattern $SuspCmdRx)) { Add-Finding 'MEDIUM' 'PS history' "$($h): $(Short $m.Line 200)" }
  }
}

# ----------------------------------------------------------------- 9. event logs
Step '9. Event logs'
$LogInfoDone = @{}
function Get-Ev([string]$Log, [int[]]$Ids) {
  $t0 = Get-Date; $e0 = $Error.Count
  $r = @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids; StartTime = $Since } -ErrorAction SilentlyContinue)
  # "no events found" is not an error for us: drop it from $Error
  for ($i = $Error.Count - $e0 - 1; $i -ge 0; $i--) { if ([string]$Error[$i].FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $Error.RemoveAt($i) } }
  if ($DebugLog) {
    if (-not $LogInfoDone.ContainsKey($Log)) {
      $LogInfoDone[$Log] = 1
      $li = Get-WinEvent -ListLog $Log -ErrorAction SilentlyContinue
      if ($li) {
        $old = @(Get-WinEvent -LogName $Log -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue)[0]; $ot = 'n/a'; $cov = $false
        if ($old) { $ot = $old.TimeCreated; $cov = ($old.TimeCreated -le $Since) }
        Dbg ("log '{0}': enabled={1} records={2} maxMB={3:N0} oldest={4} coversWindow={5}" -f $Log, $li.IsEnabled, $li.RecordCount, ($li.MaximumSizeInBytes / 1MB), $ot, $cov)
      } elseif ($Log -eq 'Security' -and -not $IsAdmin) { Dbg "log 'Security': cannot read (needs Administrator)" }
      else { Dbg "log '$Log': not present on this host (or access denied)" }
    }
    Dbg ("query '{0}' ids={1}: {2} events ({3:N1}s)" -f $Log, ($Ids -join ','), $r.Count, ((Get-Date) - $t0).TotalSeconds)
  }
  $r
}
$ev = New-Object System.Collections.ArrayList
function Add-Ev($e, [string]$Detail) { [void]$ev.Add((Obj 'TimeUtc' $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') 'Log' $e.LogName 'Id' $e.Id 'Detail' $Detail)) }

foreach ($e in (Get-Ev 'Security' 4688)) { $d = Get-EvData $e; $line = "$($d.ParentProcessName) -> $($d.NewProcessName) $($d.CommandLine)"; Add-Ev $e $line
  if ($d.ParentProcessName -match 'w3wp\.exe$') { Add-Finding 'HIGH' '4688 child of w3wp' (Short $line 250) } elseif ($line -match $SuspCmdRx) { Add-Finding 'HIGH' '4688 suspicious' (Short $line 250) } }
foreach ($e in (Get-Ev 'Security' @(4720, 4722, 4724, 4728, 4732, 4738, 4756))) { $d = Get-EvData $e; $line = "target=$($d.TargetUserName) member=$($d.MemberName) by=$($d.SubjectUserName) at $($e.TimeCreated)"; Add-Ev $e $line
  # 4738 "account changed" by the computer account (SYSTEM) happens at every boot/policy refresh: timeline only
  if ($e.Id -eq 4738 -and [string]$d.SubjectUserName -match '\$$') { Dbg "4738 by machine account (not flagged): $line"; continue }
  $sev = 'HIGH'; if ($e.Id -eq 4738) { $sev = 'MEDIUM' }
  Add-Finding $sev "Account change $($e.Id)" $line }
foreach ($e in (Get-Ev 'Security' @(4698, 4702))) { $d = Get-EvData $e; Add-Ev $e "$($d.TaskName) by $($d.SubjectUserName)"; Add-Finding 'HIGH' "Task created/updated $($e.Id)" "$($d.TaskName) by $($d.SubjectUserName)" }
foreach ($e in (Get-Ev 'Security' 1102)) { Add-Ev $e 'Security log cleared'; Add-Finding 'HIGH' 'Log cleared' "Security log cleared at $($e.TimeCreated)" }
foreach ($e in (Get-Ev 'Security' 4624)) { $d = Get-EvData $e
  if ((In $d.LogonType @('3', '10')) -and $d.TargetUserName -notmatch '\$$|ANONYMOUS') {
    Add-Ev $e "logon type $($d.LogonType) $($d.TargetDomainName)\$($d.TargetUserName) from $($d.IpAddress) ($($d.WorkstationName))"
    if ($d.IpAddress -and -not (Test-Private $d.IpAddress)) { Add-Finding 'HIGH' 'Logon from public IP' "$($d.TargetUserName) from $($d.IpAddress) type $($d.LogonType) at $($e.TimeCreated)" } } }
$fails = @(Get-Ev 'Security' 4625 | ForEach-Object { $d = Get-EvData $_; "$($d.TargetUserName) from $($d.IpAddress)" } | Group-Object | Sort-Object Count -Descending)
foreach ($g in $fails) { if ($g.Count -ge 20) { Add-Finding 'MEDIUM' 'Failed logons' "$($g.Count) x $($g.Name)" } }
Save-Csv @($fails | Select-Object Count, Name) 'failed_logons'
foreach ($e in (Get-Ev 'System' 7045)) { $d = Get-EvData $e; Add-Ev $e "$($d.ServiceName) -> $($d.ImagePath) ($($d.AccountName))"
  if ($d.ImagePath -notmatch '(?i)Windows Defender|\\DRIVERS\\|CrowdStrike') { Add-Finding 'HIGH' 'Service installed' "$($d.ServiceName) -> $($d.ImagePath) at $($e.TimeCreated)" } }
foreach ($e in (Get-Ev 'System' 104)) { $d = Get-EvData $e; Add-Ev $e "Log cleared: $($d.All)"; Add-Finding 'HIGH' 'Log cleared' "$($d.All) at $($e.TimeCreated)" }
foreach ($e in (Get-Ev 'Windows PowerShell' 400)) { $d = Get-EvData $e; $ha = [regex]::Match($d.All, 'HostApplication=([^\r\n|]*)').Groups[1].Value
  Add-Ev $e $ha; if ($ha -match $SuspCmdRx -or $ha -match $IocIpRx) { Add-Finding 'HIGH' 'PowerShell launched' (Short $ha 250) } }
$seenSb = @{}; $sbSelf = 0; $sbDup = 0
foreach ($e in (Get-Ev 'Microsoft-Windows-PowerShell/Operational' 4104)) { $d = Get-EvData $e; $m = [string]$d.ScriptBlockText
  if ($m -match 'Add-Finding|\$SuspCmdRx|IR triage') { $sbSelf++; continue }   # this script's own blocks
  $key = Short $m 150; if ($seenSb.ContainsKey($key)) { $sbDup++; continue }; $seenSb[$key] = 1
  if ($m -match $SuspCmdRx -or $m -match $IocIpRx) { Add-Ev $e (Short $m 500); Add-Finding 'HIGH' 'PS script block' (Short $m 250) } }
Dbg "4104: unique=$($seenSb.Count) skippedSelf=$sbSelf skippedDuplicate=$sbDup"
foreach ($e in (Get-Ev 'Microsoft-Windows-Windows Defender/Operational' @(1006, 1015, 1116, 1117, 5001, 5004, 5007, 5010, 5012))) { $d = Get-EvData $e
  if (In ([string]$e.Id) @('1006', '1015', '1116', '1117')) { $line = "$($d.'Threat Name') | $($d.Path) | proc=$($d.'Process Name') | user=$($d.'Detection User')"; Add-Ev $e $line; Add-Finding 'MEDIUM' 'Defender detection' $line }
  elseif (In ([string]$e.Id) @('5001', '5010', '5012')) { Add-Ev $e 'Defender protection disabled'; Add-Finding 'HIGH' 'Defender disabled' "event $($e.Id) at $($e.TimeCreated)" }
  elseif ($e.Id -eq 5007 -and $d.All -match '(?i)\\Exclusions\\') { Add-Ev $e (Short $d.All 300); Add-Finding 'HIGH' 'Defender exclusion changed' "$(Short $d.All 220) at $($e.TimeCreated)" }
  else { Add-Ev $e (Short $d.All 250) } }
foreach ($e in (Get-Ev 'Microsoft-Windows-Bits-Client/Operational' @(59, 60))) { $d = Get-EvData $e
  if ($d.url -and $d.url -notmatch '(?i)^https?://[^/]*(microsoft|windowsupdate|msedge|office|bing|digicert|crowdstrike|adobe|google|gvt1|googleapis|gstatic|mozilla|sangfor)\.') { Add-Ev $e "$($d.name) $($d.url)"; Add-Finding 'HIGH' 'BITS transfer' "$($d.name) $($d.url)" } }
foreach ($e in (Get-Ev 'Microsoft-Windows-TaskScheduler/Operational' @(106, 140, 141))) { $d = Get-EvData $e; Add-Ev $e "$($d.TaskName) by $($d.UserContext)$($d.UserName)" }
foreach ($e in (Get-Ev 'Microsoft-Windows-WMI-Activity/Operational' 5861)) { $d = Get-EvData $e; Add-Ev $e (Short $d.All 400)
  if ($d.All -match 'SCM Event Log (Filter|Consumer)|BVTFilter|BVTConsumer') { Dbg "5861 built-in subscription (not flagged)"; continue }
  Add-Finding 'HIGH' 'WMI permanent subscription' (Short $d.All 250) }
foreach ($e in (Get-Ev 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' 1149)) { $d = Get-EvData $e; Add-Ev $e "RDP auth $($d.Param2)\$($d.Param1) from $($d.Param3)"
  if ($d.Param3 -and -not (Test-Private $d.Param3)) { Add-Finding 'HIGH' 'RDP from public IP' "$($d.Param1) from $($d.Param3) at $($e.TimeCreated)" } }
foreach ($e in (Get-Ev 'Application' 1309)) { $d = Get-EvData $e; if ($d.All -match '(?i)WinSxS|WScript|NEMESIIS|aspnet_webadmin') { Add-Ev $e (Short $d.All 500); Add-Finding 'HIGH' 'ASP.NET 1309 exploit trace' (Short $d.All 200) } }
Save-Csv @($ev | Sort-Object TimeUtc) 'eventlog_timeline'
foreach ($l in @('Security', 'System', 'Application', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
                 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Bits-Client/Operational', 'Microsoft-Windows-WMI-Activity/Operational',
                 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
                 'Microsoft-Windows-Sysmon/Operational')) {
  if (-not (Get-WinEvent -ListLog $l -ErrorAction SilentlyContinue)) { Dbg "export evtx '$l': skipped (log not present or no access)"; continue }
  & wevtutil.exe epl $l (Join-Path $OutDir ('evtx\' + ($l -replace '[/ ]', '_') + '.evtx')) 2>$null
  Dbg "export evtx '$l': exit=$LASTEXITCODE"
}
Dbg "event timeline rows: $($ev.Count)"

# ----------------------------------------------------------------- 10. IIS logs
Step '10. IIS logs (exploit patterns + IOC, collect raw logs)'
# generic web-attack rules: Name, Regex, HighRisk (HighRisk + HTTP 2xx = likely successful exploitation)
$IisRules = @(
  @('ASP.NET path-compilation injection (NemesIIS-style)', '(?i)WinSxS|aspnet_webadmin|Shared\+Sub\+New|Sub\+R\(__ctrl\)|%23Const|#Const\+|#If\+P|NEMESIIS|(/\.\.\.){3,}|\s/:[\u201C\u201D\uFF02"],1\)|(%E2%80%9[CD]|%EF%BC%82).*%E2%80%A[89]', $true),
  @('NemesIIS command-output read-back (o_xxxxxx.txt)', '(?i)/o_[a-z0-9]{6}\.txt|\\o_[a-z0-9]{6}\.txt', $true),
  # public PoC / scanners (e.g. github dinosn & materaj2 CVE-2026-142748 poc.py): fixed User-Agent and cookieless token
  @('NemesIIS public PoC/scanner', '(?i)nemesiis-cve-2026-142748-poc|/\(X\(A\)\)/[^ ]*(Sub|%23If|#If)', $true),
  @('Command execution / webshell use', '(?i)cmd(\.exe)?(\+|%20)/c|powershell(\.exe)?(\+|%20|$|&)|whoami|wscript\.shell|certutil|bitsadmin|systeminfo|net1?(\.exe)?(\+|%20)(user|localgroup)|[?&](cmd|exec|command|execute)=', $true),
  @('Log4Shell / JNDI', '(?i)\$\{jndi:|%24%7Bjndi', $true),
  @('Known webshell file name', '(?i)/(aspxspy|antsword|behinder|godzilla|wso|c99|r57|b374k|cmdasp|shell|cmd)[^/ ]*\.(aspx?|ashx|asmx|php|jspx?)\b', $true),
  @('Exchange ProxyShell / ProxyLogon', '(?i)autodiscover\.json[^ ]*(powershell|mapi)|X-AnonResource|/ecp/[^ ]*\.js', $true),
  @('Telerik UI upload (CVE-2017-11317/2019-18935)', '(?i)Telerik\.Web\.UI\.WebResource\.axd\?type=rau', $true),
  @('SQL injection', '(?i)union(\+|%20)(all(\+|%20))?select|xp_cmdshell|waitfor(\+|%20)delay|information_schema|sleep%28\d|sleep\(\d', $false),
  @('Path traversal', '(?i)\.\./|\.\.\\|%2e%2e(%2f|%5c|/|\\)|\.\.%2f|\.\.%5c|%c0%ae', $false),
  @('Sensitive file probe', '(?i)/web\.config|/\.env\b|/\.git/|win\.ini|/etc/passwd|appsettings\.json|/bin/[^ ]*\.dll', $false),
  @('8.3 short-name request (iis2bleed precursor)', '(?i)/[^/ ?]{1,6}~\d[^/ ?]*', $false)
)
if ($IocIp.Count) { $IisRules += ,@('IOC IP', ('(^|\s)(' + $IocIpRx + ')(\s|$)'), $true) }
$iocStrRx = (@($IocString | Where-Object { $_.Length -ge 5 } | ForEach-Object { [regex]::Escape($_) }) -join '|')
if ($iocStrRx) { $IisRules += ,@('IOC string', $iocStrRx, $true) }
$iisAnyRx = '^#Fields:|' + (($IisRules | ForEach-Object { '(?:' + ($_[1] -replace '^\(\?i\)', '') + ')' }) -join '|')

$iisLogFiles = @(foreach ($d in ($IisLogDirs | Select-Object -Unique)) {
  Get-Files $d | Where-Object { $_.Extension -eq '.log' -and $_.FullName -match '(?i)\\(W3SVC\d+|FTPSVC\d+)\\|\\u_ex\d+|\\ex\d{6}' } })
$iisLogFiles = @($iisLogFiles | Sort-Object FullName -Unique)
$iisWin = @($iisLogFiles | Where-Object { $_.LastWriteTime -ge $Since })
Dbg ("IIS W3C log files found: {0} (in window: {1}, {2:N1} MB)" -f $iisLogFiles.Count, $iisWin.Count, (($iisWin | Measure-Object Length -Sum).Sum / 1MB))
if ($iisLogFiles.Count) { $oldest = @($iisLogFiles | Sort-Object LastWriteTime)[0]; Dbg "oldest IIS log on disk: $($oldest.FullName) ($($oldest.LastWriteTime))" }

$iisHits = @(foreach ($f in $iisWin) {
  $t0 = Get-Date; $fields = @(); $n = 0
  foreach ($m in @(Select-String -Path $f.FullName -Pattern $iisAnyRx)) {
    $line = $m.Line
    if ($line.StartsWith('#Fields:')) { $fields = @($line.Substring(8).Trim() -split ' '); continue }
    $rules = @($IisRules | Where-Object { $line -match $_[1] } | ForEach-Object { $_[0] })
    if (-not $rules.Count) { continue }
    $v = @($line -split ' '); $col = @{}
    for ($i = 0; $i -lt $fields.Count -and $i -lt $v.Count; $i++) { $col[$fields[$i]] = $v[$i] }
    $hr = @($IisRules | Where-Object { $_[2] -and ($rules -contains $_[0]) }).Count -gt 0
    $n++
    Obj 'File' $f.FullName 'Date' $col['date'] 'Time' $col['time'] 'ClientIP' $col['c-ip'] 'XFF' $col['cs(X-Forwarded-For)'] 'Method' $col['cs-method'] `
        'UriStem' (Short $col['cs-uri-stem'] 300) 'Query' (Short $col['cs-uri-query'] 300) 'Status' $col['sc-status'] 'TimeTaken' $col['time-taken'] `
        'UserAgent' (Short $col['cs(User-Agent)'] 150) 'Rules' ($rules -join '; ') 'HighRisk' $hr 'Line' (Short $line 600)
  }
  Dbg ("  {0}: {1:N1} MB, {2} hits ({3:N1}s)" -f $f.FullName, ($f.Length / 1MB), $n, ((Get-Date) - $t0).TotalSeconds) })
Save-Csv $iisHits 'iis_exploit_lines'
# one finding per rule: HIGH when a high-risk pattern got a 2xx answer, MEDIUM for attempts / low-risk hits that succeeded
foreach ($r in $IisRules) {
  $h = @($iisHits | Where-Object { ($_.Rules -split '; ') -contains $r[0] }); if (-not $h.Count) { continue }
  $ok = @($h | Where-Object { [string]$_.Status -match '^2' })
  $ips = (@($h | ForEach-Object { $_.ClientIP } | Select-Object -Unique) | Select-Object -First 8) -join ', '
  $first = @($h | Sort-Object Date, Time)[0]; $txt = "$($r[0]): $($h.Count) lines, $($ok.Count) answered 2xx; first $($first.Date) $($first.Time) UTC; IPs: $ips"
  Dbg "IIS rule '$($r[0])': $($h.Count) hits, $($ok.Count) 2xx"
  if ($r[2] -and $ok.Count) { Add-Finding 'HIGH' 'IIS exploitation (2xx)' $txt }
  elseif ($r[2] -or $ok.Count) { Add-Finding 'MEDIUM' 'IIS attack attempts' $txt }
}
# iis2bleed (CVE-2026-145705) pattern: 404 on 8.3 short names, then 206 (partial content) to the same client
$sn = @($iisHits | Where-Object { $_.Rules -match '8\.3 short-name' -and [string]$_.Status -eq '404' -and $_.ClientIP })
if ($sn.Count) {
  $snIps = @($sn | ForEach-Object { $_.ClientIP } | Select-Object -Unique | Select-Object -First 200)
  $ipRx = '\s(' + (($snIps | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\s'
  $p206 = @(foreach ($f in $iisWin) { Select-String -Path $f.FullName -Pattern $ipRx | Where-Object { $_.Line -match '\s206\s\d+\s\d+' } })
  foreach ($ip in $snIps) {
    $hit = @($p206 | Where-Object { $_.Line -match ('\s' + [regex]::Escape($ip) + '\s') })
    # sc-win32-status 0 on a short-name 404 = the short name EXISTS (e.g. WEB~1.CON = web.config); 2 = guessed wrong
    $exist = @($sn | Where-Object { $_.ClientIP -eq $ip -and $_.Line -match '\s404\s\d+\s0\s' } | ForEach-Object { $_.UriStem } | Select-Object -Unique) -join ', '
    if ($hit.Count) { Add-Finding 'HIGH' 'iis2bleed pattern (CVE-2026-145705)' "$ip : $(@($sn | Where-Object { $_.ClientIP -eq $ip }).Count) short-name 404s (existing: $exist) then $($hit.Count) x 206 - possible HTTP.sys memory leak of web.config / machineKey. Check OS is in the affected list, HTTP/2 use, and rotate keys" }
  }
  Dbg "short-name 404 clients: $($snIps.Count); clients with 206 afterwards: $(@($snIps | Where-Object { $ip = $_; @($p206 | Where-Object { $_.Line -match ('\s' + [regex]::Escape($ip) + '\s') }).Count }).Count)"
}

# copy raw IIS / HTTPERR logs of the last N days (newest first, size-capped) for offline analysis
if ($IisLogDays -gt 0) {
  # never start later than the analysis window, so the window is always fully covered by raw logs
  $cut = (Get-Date).AddDays(-$IisLogDays); if ($Since -lt $cut) { $cut = $Since }
  $errDir = "$env:windir\System32\LogFiles\HTTPERR"
  $cand = @($iisLogFiles + @(Get-Files $errDir 0 | Where-Object { $_.Extension -eq '.log' })) | Where-Object { $_ -and $_.LastWriteTime -ge $cut } | Sort-Object LastWriteTime -Descending
  $dstRoot = Join-Path $OutDir 'iis_logs'; $total = 0; $copied = 0; $skipped = 0
  $manifest = @(foreach ($f in $cand) {
    $rel = (Split-Path (Split-Path $f.FullName) -Leaf) + '\' + $f.Name
    if (($total + $f.Length) / 1MB -gt $MaxIisLogMB) { $skipped++; Obj 'Source' $f.FullName 'Copied' 'SKIPPED (size cap)' 'Size' $f.Length 'LastWrite' $f.LastWriteTime 'SHA256' ''; continue }
    $dst = Join-Path $dstRoot $rel; $null = New-Item -ItemType Directory -Force -Path (Split-Path $dst)
    $ok = $false
    try {   # IIS keeps today's log open: read with ReadWrite sharing
      $in = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $outS = [IO.File]::Create($dst)
      try { $buf = New-Object byte[] 1048576; while (($nRead = $in.Read($buf, 0, $buf.Length)) -gt 0) { $outS.Write($buf, 0, $nRead) } } finally { $outS.Close(); $in.Close() }
      [IO.File]::SetLastWriteTime($dst, $f.LastWriteTime); $ok = $true
    } catch { Dbg "copy failed: $($f.FullName) $($_.Exception.Message)" }
    if ($ok) { $total += $f.Length; $copied++ }
    Obj 'Source' $f.FullName 'Copied' $(if ($ok) { "iis_logs\$rel" } else { 'FAILED' }) 'Size' $f.Length 'LastWrite' $f.LastWriteTime 'SHA256' $(if ($ok) { Get-Sha256 $dst } else { '' })
  })
  Save-Csv $manifest 'iis_logs_manifest'
  $msg = "copied $copied IIS/HTTPERR log files ({0:N1} MB) from the last $IisLogDays days to iis_logs\" -f ($total / 1MB)
  if ($skipped) { $msg += "; $skipped older files skipped by -MaxIisLogMB $MaxIisLogMB" }
  Write-Host "  $msg"; Dbg $msg
  if (-not $cand.Count) { Dbg "no IIS logs modified in the last $IisLogDays days (IIS absent, logging off, or logs elsewhere)" }
} else { Dbg 'IIS log copy disabled (-IisLogDays 0)' }

# ----------------------------------------------------------------- 11. SQL Server error logs (DB theft with creds from web.config)
Step '11. SQL Server error logs'
$sqlLogDirs = @(Get-Wmi Win32_Service | Where-Object { $_.PathName -match 'sqlservr\.exe' } | ForEach-Object {
  $bin = $_.PathName -replace '^"([^"]+)".*$', '$1' -replace '^(\S+\.exe).*$', '$1'
  Join-Path (Split-Path (Split-Path $bin)) 'Log' })
$sqlHits = @(foreach ($d in ($sqlLogDirs | Select-Object -Unique)) {
  foreach ($f in @(Get-ChildItem -LiteralPath $d -Force | Where-Object { $_.Name -like 'ERRORLOG*' -and $_.LastWriteTime -ge $Since })) {
    foreach ($ln in @(Get-Content -LiteralPath $f.FullName)) {
      if ($ln -match '(?i)BACKUP DATABASE|Database backed up|xp_cmdshell|Configuration option|Ole Automation|clr enabled|Login succeeded for user ''sa''') { Obj 'File' $f.FullName 'Line' $ln } } } })
Save-Csv $sqlHits 'sql_errorlog_hits'
Dbg "SQL log dirs: $($sqlLogDirs -join ' | ') ; hits: $($sqlHits.Count)"
foreach ($s in $sqlHits) {
  if ($s.Line -match '(?i)xp_cmdshell|Ole Automation|clr enabled') { Add-Finding 'HIGH' 'SQL config change' (Short $s.Line 200) }
  elseif ($s.Line -match '(?i)Database backed up' -and $s.Line.Length -ge 10) { $dt = $null; try { $dt = [datetime]$s.Line.Substring(0, 19) } catch { }
    if ($dt -and $dt -ge $Since) {
      $db = [regex]::Match($s.Line, 'Database: ([^,]+)').Groups[1].Value; $dest = [regex]::Match($s.Line, "\{'([^']+)'\}").Groups[1].Value
      Add-Finding 'MEDIUM' 'SQL backup in window' "$($s.Line.Substring(0, 19)) db=$db -> $dest (expected job? who ran it?)" } }
}

# ----------------------------------------------------------------- summary
Step 'Summary'
$rank = @{ 'HIGH' = 0; 'MEDIUM' = 1; 'INFO' = 2 }
$sorted = @($Findings | Sort-Object @{ Expression = { $rank[$_.Severity] } }, Category)
Save-Csv $sorted 'FINDINGS'
$nH = @($Findings | Where-Object { $_.Severity -eq 'HIGH' }).Count
$nM = @($Findings | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
$sum = @(
  "IR triage v$ScriptVersion - $env:COMPUTERNAME - $(Get-Date)"
  "Window: since $SinceUtc UTC ($Since local)   PowerShell $($PSVersionTable.PSVersion)   Admin: $IsAdmin"
  "HIGH: $nH   MEDIUM: $nM"
  ''
  ($sorted | Format-Table Severity, Category, Detail -AutoSize -Wrap | Out-String -Width 300)
  'No findings does not prove the host is clean: IIS logs omit POST bodies and many hosts lack'
  'process-creation auditing. Correlate with EDR telemetry and firewall/proxy logs for outbound traffic.'
)
$sum | Out-File (Join-Path $OutDir 'summary.txt') -Encoding UTF8
Write-Host "HIGH: $nH   MEDIUM: $nM" -ForegroundColor $(if ($nH) { 'Red' } else { 'Green' })
Step 'End'   # closes timing of the Summary step
Save-Csv $StepTimes 'timings'
Dbg ("total runtime {0:N1}s" -f ((Get-Date) - $script:RunStart).TotalSeconds)
foreach ($s in $StepTimes) { Dbg ("  timing {0,7}s  findings={1,4}  {2}" -f $s.Seconds, $s.NewFindings, $s.Step) }
foreach ($g in @($Findings | Group-Object Severity, Category | Sort-Object Count -Descending)) { Dbg ("  finding count {0,4} x {1}" -f $g.Count, $g.Name) }
Flush-Errors
if ($DbgWriter) { try { $DbgWriter.Close() } catch { } }
if ($Transcript) { try { Stop-Transcript | Out-Null } catch { } }

$zip = "$OutDir.zip"; $zipped = $false
try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop; [IO.Compression.ZipFile]::CreateFromDirectory($OutDir, $zip); $zipped = $true } catch { }
if (-not $zipped -and (Get-Command Compress-Archive -ErrorAction SilentlyContinue)) { try { Compress-Archive -Path "$OutDir\*" -DestinationPath $zip -Force -ErrorAction Stop; $zipped = $true } catch { } }
Write-Host "`nDone. Results folder: $OutDir" -ForegroundColor Green
if ($zipped) { Write-Host "Zip: $zip" -ForegroundColor Green } else { Write-Host 'Zip not created (old .NET): copy the folder instead.' -ForegroundColor Yellow }
