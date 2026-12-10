<#
.SYNOPSIS
  Offline analyzer for Collect-IRData.ps1 output (stage 2 of 2). Runs on the ANALYST machine, never on the target.
  Applies the detection rules and IOCs of iiscvescan to the collected data and writes FINDINGS.csv, summary.txt and
  the same detail CSVs as the all-in-one Invoke-IRTriage.ps1.

  Requirements: Windows with PowerShell 5.1+ (Get-WinEvent -Path is used for the .evtx files).

  Usage:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Analyze-IRData.ps1 -Path C:\cases\IR_Collect_HOST_20261210_120000.zip
    (or drag the zip onto run_analyze.cmd)

  This script contains detection signatures, so endpoint protection may flag it. Run it on an analyst workstation
  where it is allowed, not on the investigated host.

.PARAMETER Path      Collector output folder or zip.
.PARAMETER IocFile   IOC list (default: ioc.txt beside this script).
.PARAMETER SinceUtc  Override the analysis window start (UTC). Default: the collector's window.
.PARAMETER OutDir    Output folder (default: <collection>_analysis).
#>
param(
  [Parameter(Mandatory = $true)][string]$Path,
  [string]$IocFile = '',
  [string[]]$IocIp = @(),
  [string[]]$IocString = @(),
  [string]$SinceUtc = '',
  [string]$OutDir = '',
  [switch]$DebugLog,
  [int]$MaxContentMB = 5
)
$AnalyzerVersion = '2.0.0'   # https://github.com/tongkhemmathat-dot/iiscvescan
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$RunStart = Get-Date
$Inv = [Globalization.CultureInfo]::InvariantCulture

# ----------------------------------------------------------------- load collection
$Path = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
if (-not $OutDir) { $OutDir = ($Path -replace '\.zip$', '') + '_analysis' }
$null = New-Item -ItemType Directory -Force -Path $OutDir
if ($Path -match '\.zip$') {
  $ex = Join-Path $OutDir '_collected'
  if (-not (Test-Path (Join-Path $ex 'meta'))) { Expand-Archive -LiteralPath $Path -DestinationPath $ex -Force -ErrorAction Stop }
  $Root = $ex
} else { $Root = $Path }
$hostCsv = Get-ChildItem -LiteralPath $Root -Recurse -Filter host.csv -ErrorAction SilentlyContinue | Where-Object { $_.Directory.Name -eq 'meta' } | Select-Object -First 1
if (-not $hostCsv) { Write-Host "Not a Collect-IRData.ps1 output (meta\host.csv not found): $Path" -ForegroundColor Red; exit 2 }
$Root = $hostCsv.Directory.Parent.FullName
$Meta = @{}; foreach ($r in (Import-Csv $hostCsv.FullName)) { $Meta[$r.Key] = $r.Value }
function C([string]$rel) { Join-Path $Root $rel }
function Rows([string]$rel) { $p = C $rel; if (Test-Path -LiteralPath $p) { @(Import-Csv -LiteralPath $p) } else { @() } }
function P([string]$s) { if (-not $s) { return $null }; try { [datetime]::ParseExact($s, 'yyyy-MM-ddTHH:mm:ss', $Inv) } catch { $null } }   # host-local, naive
function Load-Map([string]$area) { $h = @{}; foreach ($r in (Rows "$area\content_map.csv")) { $h[$r.Source] = (C $r.Copy) }; $h }

$Off = [int]$Meta['UtcOffsetMinutes']
if ($SinceUtc) { $SinceUtcDt = [datetime]::Parse($SinceUtc, $Inv) } else { $SinceUtcDt = P $Meta['SinceUtc'] }
$Since = $SinceUtcDt.AddMinutes($Off)                     # window start in HOST local time (file times are host local)
$SinceAbs = [datetime]::SpecifyKind($SinceUtcDt, 'Utc').ToLocalTime()   # for Get-WinEvent (absolute)
$HostRun = P $Meta['CollectedAtLocal']; $HostBoot = P $Meta['LastBoot']
$CollectorDir = ''; if ($Meta['CollectorPath']) { $CollectorDir = Split-Path $Meta['CollectorPath'] }
$CollectOut = [string]$Meta['OutDir']

# ----------------------------------------------------------------- IOCs
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$IocIp = @($IocIp | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$IocString = @($IocString | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $IocFile -and (Test-Path (Join-Path $ScriptDir 'ioc.txt'))) { $IocFile = Join-Path $ScriptDir 'ioc.txt' }
if ($IocFile -and (Test-Path -LiteralPath $IocFile)) {
  foreach ($line in @(Get-Content -LiteralPath $IocFile)) { $v = ($line -replace '#.*$', '').Trim(); if (-not $v) { continue }
    if ($v -match '^\d{1,3}(\.\d{1,3}){3}$') { $IocIp += $v } else { $IocString += $v } }
}
$IocIp = @($IocIp | Select-Object -Unique); $IocString = @($IocString | Select-Object -Unique)
$IocHashes = @($IocString | Where-Object { $_ -match '^[0-9A-Fa-f]{64}$' } | ForEach-Object { $_.ToLower() })
$IocString = @($IocString | Where-Object { $_ -notmatch '^[0-9A-Fa-f]{64}$' })

# ----------------------------------------------------------------- output helpers
$Findings = New-Object System.Collections.ArrayList; $FindSeen = @{}
$DbgWriter = $null
if ($DebugLog) { try { $DbgWriter = New-Object IO.StreamWriter((Join-Path $OutDir 'analysis_debug.log'), $false, [Text.Encoding]::UTF8); $DbgWriter.AutoFlush = $true } catch { } }
$script:StepName = 'load'
function Dbg([string]$m) { if ($DbgWriter) { $DbgWriter.WriteLine(('{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss.fff'), $script:StepName, $m)) } }
function Add-Finding([string]$Sev, [string]$Cat, [string]$Detail) {
  $k = "$Sev|$Cat|$Detail"; if ($FindSeen.ContainsKey($k)) { return }; $FindSeen[$k] = 1
  [void]$Findings.Add([pscustomobject]@{ Severity = $Sev; Category = $Cat; Detail = $Detail })
  Dbg "FINDING $Sev | $Cat | $Detail"
  $c = 'Gray'; if ($Sev -eq 'HIGH') { $c = 'Red' } elseif ($Sev -eq 'MEDIUM') { $c = 'Yellow' }
  Write-Host ("  [{0}] {1}: {2}" -f $Sev, $Cat, $Detail) -ForegroundColor $c
}
function Save-Csv($Obj, [string]$Name) { $rows = @($Obj | Where-Object { $_ }); if ($rows.Count) { $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir "$Name.csv") } }
function Step([string]$t) { $script:StepName = $t; Write-Host "`n=== $t" -ForegroundColor Cyan }
function Short([string]$s, [int]$n = 300) { if (-not $s) { return '' }; $s = $s -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }
function Test-Private([string]$ip) { $ip -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|\[?::1?\]?$|\[?fe80:|\*|-$)' }
function In([string]$v, [string[]]$set) { $set -contains $v }
function Read-Text([string]$p) { try { [IO.File]::ReadAllText($p) } catch { '' } }
function Find-InFile([string]$Path, [string[]]$Patterns) {
  if (-not $Path -or -not $Patterns.Count) { return @() }
  try { $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return @() }
  if ($fi.Length -gt $MaxContentMB * 1MB -or $fi.Length -eq 0) { return @() }
  $b = [IO.File]::ReadAllBytes($Path); $a = [Text.Encoding]::Default.GetString($b); $u = [Text.Encoding]::Unicode.GetString($b)
  @($Patterns | Where-Object { $a.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $u.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
}
function Get-EvData($e) {
  $h = @{}; $all = @()
  try {
    $x = [xml]$e.ToXml()
    foreach ($d in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) { if ($d) { $v = $d.InnerText; $n = $d.GetAttribute('Name'); if ($n) { $h[$n] = $v }; $all += $v } }
    if ($x.Event.UserData) { foreach ($c in @($x.Event.UserData.FirstChild.ChildNodes)) { if ($c) { $h[$c.LocalName] = $c.InnerText; $all += $c.InnerText } } }
  } catch { }
  $h['All'] = ($all -join ' | '); $h
}

# ----------------------------------------------------------------- detection rules (identical to Invoke-IRTriage.ps1)
$IocIpRx = ($IocIp | ForEach-Object { [regex]::Escape($_) }) -join '|'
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
# post-exploitation artefacts published for NemesIIS (CVE-2026-142748) campaigns (Huntress, Field Effect, Recon InfoSec,
# ThreatDefence, Dec 2026): command-output files, probes, droppers, miners, potato tools, persistence names
$KnownBadRx   = '(?i)\\Windows\\Temp\\(o_[a-z0-9]{6}\.txt|KB\d{5,}\.tmp|gp\.exe|svchost\.exe|svc\.exe|p\.ps1|s\.b64|nmx_[0-9a-f]{8}\.txt|hdbnljaf[^\\]*)$|\\zz_probe\.txt$|\\_vti_[0-9a-f]{6}\.aspx$|\\wwwroot\\w[0-9a-f]{8}\.aspx$|\\ProgramData\\netsvc(\\|$)|\\ProgramData\\winsvc\.exe$|\\(nm-helper|netsrv|netsvc|godpotato[^\\]*|finalnimagent|iis2|aghelper_x64|v8agent|avkiller[^\\]*)\.(exe|zip)$|\\EdgeComponentStaging(\\|$)|\\MicrosoftEdgeUpdate\.cmd$|\\[0-9a-f]{8}_svc\.cmd$|\\WinComponent\.lnk$|\\m15\.dll$|\\tesst\.json$|\\config_[a-z]{6}\.tmp$'
$KnownBadTaskRx = '(?i)^\\(WinComponent|WinUpdate|WinWatchdog|MicrosoftEdgeUpdateTask[0-9a-f]{4})$'
$VendorRx     = '(?i)\\(CrowdStrike|Sangfor|SF\\EDR|Sophos|Trend Micro|Symantec|McAfee|Kaspersky Lab|ESET|SentinelOne|Cylance|CarbonBlack|Carbon Black|Cybereason|Palo Alto Networks\\Traps|Bitdefender|Trellix|FireEye)\\|\\(!!!|\uFF70{3})[A-Za-z0-9]{6,}(\\|$)'
$NoiseRx      = '(?i)\\(Windows Defender\\(Definition Updates|Scans|Support|Platform)|Windows Defender Advanced Threat Protection|CrowdStrike|Microsoft\\Windows\\WER\\|Package Cache|Microsoft\\Edge\\|Google\\Chrome\\|INetCache|WinSxS|SoftwareDistribution|Microsoft\\Windows\\Caches|Start Menu|Microsoft\\Office\\|Mozilla\\|Microsoft\\Teams|OneDrive)\\?'
$StrongRx = '(?i)WScript\.Shell|Shell\.Application|ProcessStartInfo|Process\.Start\s*\(|cmd\.exe|/c\s+whoami|xp_cmdshell|Assembly\.Load\s*\(|antsword|chopper|NEMESIIS|eval\s*\(\s*Request|Execute\s*\(\s*Request|System\.Reflection\.Assembly|passthru\s*\(|shell_exec\s*\(|Runtime\.getRuntime\(\)\.exec'
$WeakRx   = '(?i)FromBase64String|Request\.Form\s*\[|Request\s*\[\s*"[a-z0-9_]{1,3}"\s*\]|Request\.Item|RijndaelManaged|AesManaged|CreateObject\s*\(|Server\.CreateObject|File\.WriteAll|SaveAs\s*\(|HttpPostedFile|base64_decode|\$_(POST|REQUEST)\['
$TmpPatterns = $IocString + @('WScript.Shell', 'WinSxS', 'Shared Sub New', 'aspnet_webadmin', 'ProcessStartInfo', 'cmd.exe /c', 'Shell.Application')
$SelfRx = '(?i)\\IR_Collect_|\\IR_Triage_'
if ($CollectorDir) { $SelfRx += '|^' + [regex]::Escape($CollectorDir) + '\\' }

Write-Host "IR analyzer v$AnalyzerVersion | host $($Meta['ComputerName']) | collector v$($Meta['CollectorVersion']) | window since $($SinceUtcDt.ToString('yyyy-MM-dd HH:mm')) UTC | IOC: $($IocIp.Count) IP, $($IocString.Count) strings, $($IocHashes.Count) hashes" -ForegroundColor Green
Write-Host "Collection: $Root`nOutput: $OutDir" -ForegroundColor Green
if ($Meta['IsAdmin'] -ne 'True') { Add-Finding 'MEDIUM' 'Collection not elevated' 'Collector ran without Administrator: Security log, Prefetch, BAM and other users data may be missing' }

# ----------------------------------------------------------------- 1. host / exposure
Step '1. Host and exposure'
$vuln = @()
$hasIis = ($Meta['IisInstalled'] -eq 'True')
if ($Meta['SystemWebVersion']) {
  $sv = [version]$Meta['SystemWebVersion']; $need = $null
  if ($sv.Major -eq 4 -and $sv.Minor -le 7) { $need = [version]'4.7.4152.0' }
  elseif ($sv.Major -eq 4 -and $sv.Minor -eq 8 -and $sv.Build -lt 9000) { $need = [version]'4.8.4813.0' }
  elseif ($sv.Major -eq 4 -and $sv.Minor -eq 8 -and $sv.Build -lt 10000) { $need = [version]'4.8.9366.0' }
  elseif ($sv.Major -eq 4 -and $sv.Minor -eq 8) { $need = [version]'4.8.10011.0' }
  $patched = ($need -and $sv -ge $need); $swMod = P $Meta['SystemWebModified']; $pending = ($HostBoot -and $swMod -and $swMod -gt $HostBoot)
  $vuln += "NemesIIS CVE-2026-142748 : System.Web.dll $sv (fixed >= $need) patched=$patched modified $swMod last boot $HostBoot restart pending=$pending"
  if ($hasIis -and -not $patched) { Add-Finding 'HIGH' 'NemesIIS CVE-2026-142748 not patched' "System.Web.dll $sv < $need - install the Dec 2026 .NET Framework update and restart" }
  elseif ($hasIis -and $pending) { Add-Finding 'HIGH' 'NemesIIS patch needs restart' "System.Web.dll $sv updated $swMod after last boot $HostBoot - restart the server" }
}
$bld = [int]$Meta['CurrentBuild']; $ubr = [int]$Meta['UBR']; $isServer = ($Meta['ProductType'] -ne '1')
$fixMap = @{ 26200 = 10185; 26300 = 10185; 28000 = 3779; 20348 = 6016; 17763 = 9623; 19044 = 7940; 19045 = 7940 }
$fixUbr = $null; if ($bld -eq 26100) { if ($isServer) { $fixUbr = 33917 } else { $fixUbr = 10185 } } elseif ($fixMap.ContainsKey($bld)) { $fixUbr = $fixMap[$bld] }
$h2off = ($Meta['EnableHttp2Tls'] -eq '0') -and ($Meta['EnableHttp2Cleartext'] -eq '0'); $h3on = ($Meta['EnableHttp3'] -eq '1')
if ($fixUbr) {
  $h2p = ($ubr -ge $fixUbr)
  $vuln += "iis2bleed CVE-2026-145705 : OS build $bld.$ubr (fixed >= $bld.$fixUbr) patched=$h2p HTTP/2 disabled=$h2off HTTP/3 enabled=$h3on http.sys $($Meta['HttpSysVersion'])"
  if ($hasIis -and -not $h2p -and -not ($h2off -and -not $h3on)) { Add-Finding 'HIGH' 'iis2bleed CVE-2026-145705 not patched' "OS build $bld.$ubr < $bld.$fixUbr and HTTP/2 or HTTP/3 enabled - patch or disable HTTP/2+HTTP/3, then rotate machineKey / web.config secrets" }
} else { $vuln += "iis2bleed CVE-2026-145705 : OS build $bld.$ubr not in the affected list  HTTP/2 disabled=$h2off HTTP/3 enabled=$h3on" }
$vuln += "ASP.NET AutoGenKeys subkeys: $($Meta['AutoGenKeysSubkeys'])"
$vuln += "8.3 short names: " + ((Get-Content (C 'meta\8dot3.txt') -ErrorAction SilentlyContinue) -join ' ')
$cov = @(foreach ($l in (Rows 'meta\eventlogs.csv')) {
  $o = $null; if ($l.Oldest) { $o = [datetime]::ParseExact($l.Oldest.TrimEnd('Z'), 'yyyy-MM-ddTHH:mm:ss', $Inv) }
  $covers = ($l.Present -eq 'True' -and $o -and $o -le $SinceUtcDt)
  if ($l.Present -eq 'True' -and $l.Log -in @('Security', 'System', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational') -and -not $covers) { Add-Finding 'MEDIUM' 'Event log does not cover window' "$($l.Log): oldest event $($l.Oldest) is after window start $($SinceUtcDt.ToString('yyyy-MM-ddTHH:mm:ss'))Z" }
  "{0,-75} present={1} enabled={2} records={3} oldest={4} coversWindow={5}" -f $l.Log, $l.Present, $l.Enabled, $l.Records, $l.Oldest, $covers })
@("Analyzer v$AnalyzerVersion  collector v$($Meta['CollectorVersion'])", '') + @($Meta.Keys | Sort-Object | ForEach-Object { "{0,-24}: {1}" -f $_, $Meta[$_] }) +
  @('', 'Vulnerability / exposure status:') + $vuln + @('', 'Event log coverage:') + $cov + @('', 'Hotfixes:') +
  @(Rows 'meta\hotfixes.csv' | Sort-Object InstalledOn -Descending | Select-Object -First 20 | ForEach-Object { "$($_.HotFixID)  $($_.InstalledOn)  $($_.Description)" }) |
  Out-File (Join-Path $OutDir 'hostinfo.txt') -Encoding UTF8
if ($Meta['ProcessCreationCmdLine'] -ne '1') { Dbg 'process creation command-line auditing not configured' }

# ----------------------------------------------------------------- 2. IIS configuration
Step '2. IIS configuration'
$ahMod = P $Meta['AppHostModified']
if ($ahMod -and $ahMod -ge $Since) { Add-Finding 'MEDIUM' 'IIS config' "applicationHost.config modified $ahMod (check for new modules/handlers/virtual dirs)" }
$mods = Rows 'iis\global_modules.csv'
foreach ($m in $mods) {
  $mod = P $m.Modified
  if ($m.Image -notmatch '(?i)\\inetsrv\\|\\Microsoft\.NET\\|IIS Express|\\IIS\\|\\Microsoft Web Deploy|\\IIS Advanced Logging' -or $m.SigStatus -ne 'Valid' -or ($mod -and $mod -ge $Since)) {
    $sev = 'HIGH'; if ($mod -and $mod -lt $Since -and $m.Image -match '(?i)^[A-Z]:\\Program Files') { $sev = 'MEDIUM' }
    Add-Finding $sev 'IIS native module' "$($m.Name) -> $($m.Image) (sig=$($m.SigStatus), modified $mod) - IIS module backdoors are a known persistence" }
}
Save-Csv $mods 'iis_global_modules'
$WebRoots = @(Rows 'iis\webroots.csv' | ForEach-Object { $_.PhysicalPath } | Select-Object -Unique)
$WebRoots | Out-File (Join-Path $OutDir 'iis_webroots.txt') -Encoding UTF8

# ----------------------------------------------------------------- 3. web roots
Step '3. Web roots'
$wmap = Load-Map 'webroot'
$web = @(foreach ($f in (Rows 'webroot\files.csv')) {
  if (-not ($WebExt -contains $f.Ext)) { continue }
  $cp = $wmap[$f.Path]; $txt = ''; if ($cp) { $txt = Read-Text $cp }
  $strong = (@([regex]::Matches($txt, $StrongRx) | ForEach-Object { $_.Value }) | Select-Object -Unique) -join ','
  $weak = (@([regex]::Matches($txt, $WeakRx) | ForEach-Object { $_.Value }) | Select-Object -Unique) -join ','
  $cr = P $f.Created; $md = P $f.Modified; $new = (($cr -and $cr -ge $Since) -or ($md -and $md -ge $Since))
  if ($strong) { Add-Finding 'HIGH' 'Webshell?' "$($f.Path) [$strong] created $cr modified $md" }
  elseif ($new -and $f.Ext -ne '.config') { Add-Finding 'HIGH' 'New web script' "$($f.Path) created $cr modified $md [$weak]" }
  elseif ($new) { Add-Finding 'MEDIUM' 'web.config changed' "$($f.Path) modified $md (check for added handlers/modules)" }
  if ($f.Ext -eq '.config' -and $txt -match '(?i)<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-F]{16,}') { Add-Finding 'MEDIUM' 'Explicit machineKey in config' "$($f.Path) - rotate if this host was exposed to CVE-2026-142748 / CVE-2026-145705" }
  if ($f.Path -match '(?i)\\aspnet_client\\' -and $f.Ext -ne '.js') { Add-Finding 'HIGH' 'aspnet_client' "$($f.Path) created $cr - this folder should only contain .js files" }
  if ($f.SHA256 -and $IocHashes -contains $f.SHA256.ToLower()) { Add-Finding 'HIGH' 'File' "$($f.Path) [IOC_HASH]" }
  if ($f.Path -match $KnownBadRx) { Add-Finding 'HIGH' 'Known campaign artefact' "$($f.Path) created $cr" }
  [pscustomobject]@{ Path = $f.Path; Size = $f.Size; Created = $f.Created; Modified = $f.Modified; NewInWindow = $new; Strong = $strong; Weak = $weak; Copied = [bool]$cp; SHA256 = $f.SHA256 }
})
Save-Csv $web 'webroot_scripts'
if (-not $wmap.Count -and $web.Count) { Add-Finding 'MEDIUM' 'Web content not collected' 'Collector ran with -NoWebContent: webshell content rules could not run' }

# ----------------------------------------------------------------- 4. ASP.NET compilation cache
Step '4. Temporary ASP.NET Files'
$tmap = Load-Map 'tempaspnet'
$asp = @(foreach ($f in (Rows 'tempaspnet\files.csv' | Where-Object { $_.InWindow -eq 'True' })) {
  $hit = (Find-InFile $tmap[$f.Path] $TmpPatterns) -join ','
  if ($hit) { Add-Finding 'HIGH' 'Compiled payload' "$($f.Path) [$hit] created $($f.Created) - preserve as evidence" }
  [pscustomobject]@{ Path = $f.Path; Size = $f.Size; Created = $f.Created; Modified = $f.Modified; Hits = $hit; SHA256 = $f.SHA256 }
})
Save-Csv $asp 'temp_aspnet_files'

# ----------------------------------------------------------------- 5. files
Step '5. Files'
foreach ($t in (Rows 'files\top_folders.csv')) {
  $cr = P $t.Created; if (-not $cr -or $cr -lt $Since) { continue }
  if ($t.Path -match $SelfRx -or $t.Path -eq $CollectOut -or ($CollectorDir -and $t.Path -eq $CollectorDir) -or $t.Path -match $VendorRx) { continue }
  Add-Finding 'MEDIUM' 'New top-level folder' "$($t.Path) created $cr"
}
$fmap = Load-Map 'files'
$fileRows = @(foreach ($f in (Rows 'files\changed.csv')) {
  if ($f.Path -match $NoiseRx -or $f.Path -match $VendorRx -or $f.Path -match $SelfRx) { continue }
  $ext = $f.Ext; $size = [int64]$f.Size; $cr = P $f.Created; $flag = @()
  $isPE = $PeExt -contains $ext; $isScript = $ScriptExt -contains $ext
  if ($isPE -and $f.Path -match $DropDirRx -and $f.SigStatus -ne 'Valid') { $flag += 'UNSIGNED_PE_IN_DROP_DIR' }
  if ($isScript -and $f.Path -match $ScriptDropRx) { $flag += 'SCRIPT_IN_DROP_DIR' }
  if ($ArchiveExt -contains $ext) { $flag += 'ARCHIVE_OR_DUMP' }
  if ($size -ge 100MB) { $flag += 'LARGE' }
  $name = Split-Path $f.Path -Leaf
  if ($name -match $ExfilToolRx) { $flag += 'TOOL_NAME' }
  if ($name -match '(?i)^(.*lsass.*|sam(\.hiv|\.save|\.bak)?|system(\.hiv|\.save)|security(\.hiv|\.save)|ntds\.dit)$' -and $f.Path -notmatch '(?i)\\System32\\config\\') { $flag += 'CREDENTIAL_DUMP' }
  if ($IocString -contains $name) { $flag += 'IOC_NAME' }
  if ($f.SHA256 -and $IocHashes -contains $f.SHA256.ToLower()) { $flag += 'IOC_HASH' }
  if ($f.Path -match $KnownBadRx) { $flag += 'KNOWN_BAD_NAME' }
  $ioc = ''; if ($fmap[$f.Path]) { $ioc = (Find-InFile $fmap[$f.Path] ($IocString + $IocIp)) -join ','; if ($ioc) { $flag += 'IOC_CONTENT' } }
  $fl = $flag -join ';'
  if ($fl) { Dbg "file flags=[$fl] sig=$($f.SigStatus) ioc=[$ioc] $($f.Path)" }
  if ($fl -match 'IOC_CONTENT|IOC_NAME|IOC_HASH|KNOWN_BAD_NAME|CREDENTIAL_DUMP') { Add-Finding 'HIGH' 'File' "$($f.Path) [$fl] $ioc created $cr" }
  elseif ($fl -match 'UNSIGNED_PE_IN_DROP_DIR') { Add-Finding 'HIGH' 'Unsigned exe/dll in drop dir' "$($f.Path) created $cr sig=$($f.SigStatus)" }
  elseif ($fl -match 'SCRIPT_IN_DROP_DIR') { Add-Finding 'HIGH' 'Script in drop dir' "$($f.Path) created $cr" }
  elseif ($fl -match 'ARCHIVE_OR_DUMP' -and $cr -and $cr -ge $Since -and $size -gt 0 -and $f.Path -notmatch '(?i)\\Users\\[^\\]+\\(Downloads|Documents|Desktop)\\|\\Windows\\(Logs|Minidump)\\|\\WER\\|\.inCaseOfCorruption\.bak$') {
    $sev = 'MEDIUM'; if ((In $ext @('.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.cab')) -or $size -ge 1MB) { $sev = 'HIGH' }
    Add-Finding $sev 'Possible data staging' "$($f.Path) size=$([math]::Round($size / 1MB, 1))MB created $cr" }
  elseif ($fl -match 'LARGE' -and $cr -and $cr -ge $Since) { Add-Finding 'MEDIUM' 'Large new file' "$($f.Path) size=$([math]::Round($size / 1MB, 1))MB created $cr" }
  elseif ($fl -match 'TOOL_NAME') { Add-Finding 'MEDIUM' 'Tool on disk' "$($f.Path) created $cr" }
  $f | Add-Member NoteProperty Flags $fl -PassThru | Add-Member NoteProperty IocHits $ioc -PassThru
})
Save-Csv $fileRows 'files_new_or_modified'
$tools = @(Rows 'files\exe_inventory.csv' | Where-Object { (Split-Path $_.Path -Leaf) -match $ExfilToolRx })
Save-Csv $tools 'tools_on_disk'
foreach ($t in $tools) { $cr = P $t.Created; if ($cr -and $cr -ge $Since) { Add-Finding 'HIGH' 'Tool dropped in window' "$($t.Path) created $cr" } }
foreach ($l in (Rows 'files\locations.csv')) {
  if ($l.Path -match $NoiseRx -or $l.Path -match $SelfRx) { continue }
  if ($l.Path -match $KnownBadRx) { Add-Finding 'HIGH' 'Known campaign artefact' "$($l.Path) created $($l.Created) size=$($l.Size) sha256=$($l.SHA256)" }
  elseif ($l.SHA256 -and $IocHashes -contains $l.SHA256.ToLower()) { Add-Finding 'HIGH' 'File' "$($l.Path) [IOC_HASH]" }
}

# ----------------------------------------------------------------- 6. persistence
Step '6. Persistence'
$pmap = @{}; foreach ($r in (Rows 'persistence\content_map.csv')) { $pmap[[string]$r.Index] = (C $r.Copy) }
$tasks = @(foreach ($t in (Rows 'persistence\tasks.csv')) {
  $x = $null; try { $x = [xml](Read-Text $pmap[[string]$t.Index]) } catch { }
  if (-not $x -or -not $x.Task) { continue }
  $acts = @(); foreach ($ex in @($x.Task.Actions.Exec)) { if ($ex) { $acts += ("$($ex.Command) $($ex.Arguments)").Trim() } }
  foreach ($co in @($x.Task.Actions.ComHandler)) { if ($co) { $acts += "COM $($co.ClassId)" } }
  $act = $acts -join ' || '; $name = $t.Task; $runAs = ''; try { $runAs = $x.Task.Principals.Principal.UserId } catch { }
  $cr = P $t.Created; $md = P $t.Modified
  $susp = ($act -notmatch $NoiseRx) -and (($act -match $SuspCmdRx) -or ($act -match $HotDirRx) -or ($act -match '(?i)powershell.+-w(indowstyle)?\s+hidden'))
  if ($name -match $KnownBadTaskRx -or $act -match $KnownBadRx) { Add-Finding 'HIGH' 'Scheduled task (known campaign name)' "$name -> $(Short $act 200) (file modified $md)" }
  $trusted = ($act -match '(?i)^"?(%windir%|%systemroot%|[A-Z]:\\Windows)\\|^"?([A-Z]:\\Program Files|%ProgramFiles)') -and -not $susp
  if ((($cr -and $cr -ge $Since) -or ($md -and $md -ge $Since)) -and $name -notmatch '^\\Microsoft\\') {
    $sev = 'HIGH'; if ($trusted) { $sev = 'MEDIUM' }; Add-Finding $sev 'Scheduled task new/changed' "$name -> $(Short $act 200) (file modified $md)" }
  elseif ($susp) { Add-Finding 'MEDIUM' 'Scheduled task risky action (unchanged in window)' "$name -> $(Short $act 200) (file modified $md)" }
  [pscustomobject]@{ Task = $name; Author = $x.Task.RegistrationInfo.Author; Registered = $x.Task.RegistrationInfo.Date; RunAs = $runAs; FileCreated = $t.Created; FileModified = $t.Modified; Action = $act }
})
Save-Csv $tasks 'scheduled_tasks'
$svcs = Rows 'persistence\services.csv'
foreach ($s in $svcs) { if ($s.Path -notmatch $NoiseRx -and ($s.Path -match $SuspCmdRx -or $s.Path -match '(?i)(powershell|cmd(\.exe)?\s+/c|mshta|rundll32\.exe\s+[^,]*\\(Temp|ProgramData|Users)\\|regsvr32|wscript|cscript)' -or $s.Path -match $HotDirRx)) { Add-Finding 'HIGH' 'Service suspicious path' "$($s.Name): $(Short $s.Path 200)" } }
Save-Csv $svcs 'services'
$auto = Rows 'persistence\autoruns.csv'
foreach ($a in $auto) {
  switch ($a.Type) {
    'Run' { if ($a.Value -match $SuspCmdRx -or $a.Value -match $HotDirRx -or $a.Value -match '(?i)(powershell|mshta|wscript|cscript|cmd(\.exe)?\s+/c)') { Add-Finding 'HIGH' 'Run key' "$($a.Key)\$($a.Name) = $(Short $a.Value 200)" }
            if ($a.Name -eq 'WinComponent' -or $a.Value -match $KnownBadRx) { Add-Finding 'HIGH' 'Autorun (known campaign name)' "$($a.Key)\$($a.Name) = $(Short $a.Value 200)" } }
    'Winlogon' { if ($a.Name -eq 'Userinit' -and $a.Value -and $a.Value -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Add-Finding 'HIGH' 'Winlogon' "Userinit = $($a.Value)" }
                 if ($a.Name -eq 'Shell' -and $a.Value -and $a.Value -notmatch '^(?i)explorer\.exe$') { Add-Finding 'HIGH' 'Winlogon' "Shell = $($a.Value)" } }
    'AppInit' { if ($a.Value) { Add-Finding 'HIGH' 'AppInit_DLLs' $a.Value } }
    'IFEO' { Add-Finding 'HIGH' 'IFEO debugger' "$(Split-Path $a.Key -Leaf) -> $($a.Value)" }
    'StartupFolder' { $cr = $null; if ($a.Value -match 'created (\S+)') { $cr = P $Matches[1] }; if ($cr -and $cr -ge $Since) { Add-Finding 'HIGH' 'Startup folder (new)' "$($a.Key)\$($a.Name) $($a.Value)" } }
  }
}
Save-Csv $auto 'autoruns_registry'
$wmi = Rows 'persistence\wmi.csv'
foreach ($w in $wmi) { if ($w.Type -ne 'Filter' -and $w.Name -notmatch '^(SCM Event Log Consumer|BVTConsumer|NTEventLogConsumer)') { Add-Finding 'HIGH' 'WMI persistence' "$($w.Type) $($w.Name): $(Short $w.Detail 200)" } }
Save-Csv $wmi 'wmi_subscriptions'
$excl = Rows 'persistence\defender_exclusions.csv'
foreach ($x1 in $excl) { if ($x1.Value -match $HotDirRx -or $x1.Value -match $KnownBadRx -or $x1.Value -match '(?i)^[A-Z]:\\?$|\\inetpub|\\Users\\Public|\\ProgramData\\[^\\]+\\?$') { Add-Finding 'HIGH' 'Defender exclusion (risky)' "$($x1.Type): $($x1.Value)" } }
Save-Csv $excl 'defender_exclusions'
$users = Rows 'persistence\users.csv'
foreach ($u in $users) {
  $pw = P $u.PasswordLastSet; if ($pw -and $pw -ge $Since) { Add-Finding 'MEDIUM' 'Account' "$($u.Name) password set $pw (new account or reset?)" }
  $desc = [string]$u.Description
  if ($desc -and $desc -notmatch '\s' -and $desc.Length -ge 8 -and $desc -match '\d' -and $desc -match '[A-Za-z]' -and $desc -match '[^A-Za-z0-9]') { Add-Finding 'HIGH' 'Credential in account description' "account '$($u.Name)' description looks like a password (value not shown) - change it and clear the description" }
}
Save-Csv ($users | Select-Object Name, Enabled, PasswordLastSet, LastLogon) 'local_users'
Save-Csv (Rows 'persistence\admins.csv') 'local_admins'

# ----------------------------------------------------------------- 7. live state
Step '7. Processes and network'
$procs = Rows 'live\processes.csv'
foreach ($p in $procs) {
  if ($p.Parent -eq 'w3wp.exe' -and -not (In $p.Name @('conhost.exe', 'php-cgi.exe', 'dotnet.exe', 'csc.exe', 'vbc.exe', 'cvtres.exe', 'WerFault.exe'))) { Add-Finding 'HIGH' 'Child of w3wp' "$($p.Name) PID $($p.PID): $(Short $p.CommandLine 200)" }
  if ($p.CommandLine -match $SuspCmdRx -and $p.CommandLine -notmatch 'Collect-IRData\.ps1') { Add-Finding 'HIGH' 'Suspicious process' "$($p.Name) PID $($p.PID): $(Short $p.CommandLine 200)" }
  elseif ($p.Path -match $DropDirRx -and $p.Path -notmatch $NoiseRx -and $p.Signature -and $p.Signature -ne 'Valid') { Add-Finding 'MEDIUM' 'Unsigned process from drop dir' "$($p.Name) PID $($p.PID): $($p.Path)" }
}
Save-Csv $procs 'processes'
$conns = Rows 'live\tcp.csv'
foreach ($c in $conns) {
  $ra = ([string]$c.RemoteAddress).Trim('[', ']')
  if ($ra -match "^($IocIpRx)$") { Add-Finding 'HIGH' 'Connection to IOC' "$($c.Process) PID $($c.PID) -> $($ra):$($c.RemotePort) $($c.State)" }
  elseif ($c.State -match '(?i)Established|SynSent|SYN_SENT' -and -not (Test-Private $ra) -and (In $c.Process @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'w3wp.exe', 'wscript.exe', 'cscript.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe'))) {
    Add-Finding 'HIGH' 'Outbound from LOLBin' "$($c.Process) PID $($c.PID) -> $($ra):$($c.RemotePort)" }
}
Save-Csv $conns 'tcp_connections'
foreach ($r in (Rows 'live\dns.csv')) { if ([string]$r.Data -match "^($IocIpRx)$") { Add-Finding 'HIGH' 'DNS cache IOC' "$($r.Entry) -> $($r.Data)" } }
if (Test-Path (C 'live\dns.txt')) { if (((Get-Content (C 'live\dns.txt')) -join "`n") -match $IocIpRx) { Add-Finding 'HIGH' 'DNS cache IOC' 'IOC IP present in ipconfig /displaydns (live\dns.txt)' } }
foreach ($fw in @(Get-ChildItem (C 'live\firewall') -File -ErrorAction SilentlyContinue)) {
  $mm = @(Select-String -LiteralPath $fw.FullName -Pattern $IocIpRx)
  if ($mm.Count) { $mm | ForEach-Object { $_.Line } | Out-File (Join-Path $OutDir 'firewall_ioc_lines.txt') -Append -Encoding UTF8; Add-Finding 'HIGH' 'Firewall log IOC' "$($mm.Count) lines in $($fw.Name)" }
}

# ----------------------------------------------------------------- 8. execution traces
Step '8. Execution traces'
$pf = @(Rows 'exec\prefetch.csv' | Where-Object { $d = P $_.Modified; $d -and $d -ge $Since })
foreach ($x in $pf) { if ($x.Name -match '^(POWERSHELL|PWSH|CMD|CERTUTIL|BITSADMIN|MSHTA|RUNDLL32|REGSVR32|WSCRIPT|CSCRIPT|WHOAMI|SYSTEMINFO|NET1?|NLTEST|7Z|RAR|CURL|RCLONE|PROCDUMP|NTDSUTIL|VSSADMIN)\.EXE') { Add-Finding 'MEDIUM' 'Prefetch' "$($x.Name) last run $($x.Modified)" } }
Save-Csv $pf 'prefetch'
$bam = @(Rows 'exec\bam.csv' | Where-Object { $d = P $_.LastRun; $d -and $d -ge $Since })
foreach ($b in $bam) {
  $lr = P $b.LastRun
  if ($HostRun -and $lr -ge $HostRun.AddMinutes(-3) -and $b.Program -match '(?i)\\(cmd|powershell|conhost)\.exe$') { continue }
  if ($b.Program -match $DropDirRx -or $b.Program -match '(?i)(powershell|cmd|certutil|bitsadmin|mshta|rclone|7z|rar|curl|whoami|systeminfo)\.exe$') { Add-Finding 'MEDIUM' 'BAM execution' "$($b.Program) at $($b.LastRun)" }
}
Save-Csv $bam 'bam_recent_exec'
foreach ($h in @(Get-ChildItem (C 'exec') -Filter 'pshistory_*.txt' -ErrorAction SilentlyContinue)) {
  Copy-Item $h.FullName $OutDir
  foreach ($m in @(Select-String -LiteralPath $h.FullName -Pattern $SuspCmdRx)) { Add-Finding 'MEDIUM' 'PS history' "$($h.Name): $(Short $m.Line 200)" }
}

# ----------------------------------------------------------------- 9. event logs
Step '9. Event logs'
function EvFile([string]$Log) { C ('evtx\' + ($Log -replace '[/ ]', '_') + '.evtx') }
function Get-Ev([string]$Log, [int[]]$Ids) { $f = EvFile $Log; if (-not (Test-Path -LiteralPath $f)) { return @() }
  @(Get-WinEvent -FilterHashtable @{ Path = $f; Id = $Ids; StartTime = $SinceAbs } -ErrorAction SilentlyContinue) }
$ev = New-Object System.Collections.ArrayList
function Add-Ev($e, [string]$Detail) { [void]$ev.Add([pscustomobject]@{ TimeUtc = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); Log = $e.LogName; Id = $e.Id; Detail = $Detail }) }
foreach ($e in (Get-Ev 'Security' 4688)) { $d = Get-EvData $e; $line = "$($d.ParentProcessName) -> $($d.NewProcessName) $($d.CommandLine)"; Add-Ev $e $line
  if ($d.ParentProcessName -match 'w3wp\.exe$') { Add-Finding 'HIGH' '4688 child of w3wp' (Short $line 250) } elseif ($line -match $SuspCmdRx) { Add-Finding 'HIGH' '4688 suspicious' (Short $line 250) } }
foreach ($e in (Get-Ev 'Security' @(4720, 4722, 4724, 4728, 4732, 4738, 4756))) { $d = Get-EvData $e; $line = "target=$($d.TargetUserName) member=$($d.MemberName) by=$($d.SubjectUserName) at $($e.TimeCreated)"; Add-Ev $e $line
  if ($e.Id -eq 4738 -and [string]$d.SubjectUserName -match '\$$') { continue }
  $sev = 'HIGH'; if ($e.Id -eq 4738) { $sev = 'MEDIUM' }; Add-Finding $sev "Account change $($e.Id)" $line }
foreach ($e in (Get-Ev 'Security' @(4698, 4702))) { $d = Get-EvData $e; Add-Ev $e "$($d.TaskName) by $($d.SubjectUserName)"; Add-Finding 'HIGH' "Task created/updated $($e.Id)" "$($d.TaskName) by $($d.SubjectUserName)" }
foreach ($e in (Get-Ev 'Security' 1102)) { Add-Ev $e 'Security log cleared'; Add-Finding 'HIGH' 'Log cleared' "Security log cleared at $($e.TimeCreated)" }
foreach ($e in (Get-Ev 'Security' 4624)) { $d = Get-EvData $e
  if ((In $d.LogonType @('3', '10')) -and $d.TargetUserName -notmatch '\$$|ANONYMOUS') { Add-Ev $e "logon type $($d.LogonType) $($d.TargetDomainName)\$($d.TargetUserName) from $($d.IpAddress) ($($d.WorkstationName))"
    if ($d.IpAddress -and -not (Test-Private $d.IpAddress)) { Add-Finding 'HIGH' 'Logon from public IP' "$($d.TargetUserName) from $($d.IpAddress) type $($d.LogonType) at $($e.TimeCreated)" } } }
$fails = @(Get-Ev 'Security' 4625 | ForEach-Object { $d = Get-EvData $_; "$($d.TargetUserName) from $($d.IpAddress)" } | Group-Object | Sort-Object Count -Descending)
foreach ($g in $fails) { if ($g.Count -ge 20) { Add-Finding 'MEDIUM' 'Failed logons' "$($g.Count) x $($g.Name)" } }
Save-Csv @($fails | Select-Object Count, Name) 'failed_logons'
foreach ($e in (Get-Ev 'System' 7045)) { $d = Get-EvData $e; Add-Ev $e "$($d.ServiceName) -> $($d.ImagePath) ($($d.AccountName))"
  if ($d.ImagePath -notmatch '(?i)Windows Defender|\\DRIVERS\\|CrowdStrike') { Add-Finding 'HIGH' 'Service installed' "$($d.ServiceName) -> $($d.ImagePath) at $($e.TimeCreated)" } }
foreach ($e in (Get-Ev 'System' 104)) { $d = Get-EvData $e; Add-Ev $e "Log cleared: $($d.All)"; Add-Finding 'HIGH' 'Log cleared' "$($d.All) at $($e.TimeCreated)" }
foreach ($e in (Get-Ev 'Windows PowerShell' 400)) { $d = Get-EvData $e; $ha = [regex]::Match($d.All, 'HostApplication=([^\r\n|]*)').Groups[1].Value
  Add-Ev $e $ha; if (($ha -match $SuspCmdRx -or $ha -match $IocIpRx) -and $ha -notmatch 'Collect-IRData\.ps1') { Add-Finding 'HIGH' 'PowerShell launched' (Short $ha 250) } }
$seenSb = @{}
foreach ($e in (Get-Ev 'Microsoft-Windows-PowerShell/Operational' 4104)) { $d = Get-EvData $e; $m = [string]$d.ScriptBlockText
  if ($m -match 'Add-Finding|\$SuspCmdRx|IR triage|IR collector|Copy-Ev') { continue }
  $key = Short $m 150; if ($seenSb.ContainsKey($key)) { continue }; $seenSb[$key] = 1
  if ($m -match $SuspCmdRx -or $m -match $IocIpRx) { Add-Ev $e (Short $m 500); Add-Finding 'HIGH' 'PS script block' (Short $m 250) } }
foreach ($e in (Get-Ev 'Microsoft-Windows-Windows Defender/Operational' @(1006, 1015, 1116, 1117, 5001, 5004, 5007, 5010, 5012))) { $d = Get-EvData $e
  if (In ([string]$e.Id) @('1006', '1015', '1116', '1117')) { $line = "$($d.'Threat Name') | $($d.Path) | proc=$($d.'Process Name') | user=$($d.'Detection User')"; Add-Ev $e $line; Add-Finding 'MEDIUM' 'Defender detection' $line }
  elseif (In ([string]$e.Id) @('5001', '5010', '5012')) { Add-Ev $e 'Defender protection disabled'; Add-Finding 'HIGH' 'Defender disabled' "event $($e.Id) at $($e.TimeCreated)" }
  elseif ($e.Id -eq 5007 -and $d.All -match '(?i)\\Exclusions\\') { Add-Ev $e (Short $d.All 300); Add-Finding 'HIGH' 'Defender exclusion changed' "$(Short $d.All 220) at $($e.TimeCreated)" }
  else { Add-Ev $e (Short $d.All 250) } }
foreach ($e in (Get-Ev 'Microsoft-Windows-Bits-Client/Operational' @(59, 60))) { $d = Get-EvData $e
  if ($d.url -and $d.url -notmatch '(?i)^https?://[^/]*(microsoft|windowsupdate|msedge|office|bing|digicert|crowdstrike|adobe|google|gvt1|googleapis|gstatic|mozilla|sangfor)\.') { Add-Ev $e "$($d.name) $($d.url)"; Add-Finding 'HIGH' 'BITS transfer' "$($d.name) $($d.url)" } }
foreach ($e in (Get-Ev 'Microsoft-Windows-TaskScheduler/Operational' @(106, 140, 141))) { $d = Get-EvData $e; Add-Ev $e "$($d.TaskName) by $($d.UserContext)$($d.UserName)" }
foreach ($e in (Get-Ev 'Microsoft-Windows-WMI-Activity/Operational' 5861)) { $d = Get-EvData $e; Add-Ev $e (Short $d.All 400)
  if ($d.All -match 'SCM Event Log (Filter|Consumer)|BVTFilter|BVTConsumer') { continue }; Add-Finding 'HIGH' 'WMI permanent subscription' (Short $d.All 250) }
foreach ($e in (Get-Ev 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' 1149)) { $d = Get-EvData $e; Add-Ev $e "RDP auth $($d.Param2)\$($d.Param1) from $($d.Param3)"
  if ($d.Param3 -and -not (Test-Private $d.Param3)) { Add-Finding 'HIGH' 'RDP from public IP' "$($d.Param1) from $($d.Param3) at $($e.TimeCreated)" } }
foreach ($e in (Get-Ev 'Application' 1309)) { $d = Get-EvData $e; if ($d.All -match '(?i)WinSxS|WScript|NEMESIIS|aspnet_webadmin') { Add-Ev $e (Short $d.All 500); Add-Finding 'HIGH' 'ASP.NET 1309 exploit trace' (Short $d.All 200) } }
Save-Csv @($ev | Sort-Object TimeUtc) 'eventlog_timeline'

# ----------------------------------------------------------------- 10. IIS logs
Step '10. IIS logs'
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
$iisFiles = @(Get-ChildItem (C 'iis_logs') -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.Directory.Name -notmatch '^HTTPERR$' })
Write-Host "  IIS log files: $($iisFiles.Count)"
$iisHits = @(foreach ($f in $iisFiles) {
  $fields = @()
  foreach ($m in @(Select-String -LiteralPath $f.FullName -Pattern $iisAnyRx)) {
    $line = $m.Line
    if ($line.StartsWith('#Fields:')) { $fields = @($line.Substring(8).Trim() -split ' '); continue }
    $rules = @($IisRules | Where-Object { $line -match $_[1] } | ForEach-Object { $_[0] }); if (-not $rules.Count) { continue }
    $v = @($line -split ' '); $col = @{}; for ($i = 0; $i -lt $fields.Count -and $i -lt $v.Count; $i++) { $col[$fields[$i]] = $v[$i] }
    $hr = @($IisRules | Where-Object { $_[2] -and ($rules -contains $_[0]) }).Count -gt 0
    [pscustomobject]@{ File = $f.FullName.Substring($Root.Length + 1); Date = $col['date']; Time = $col['time']; ClientIP = $col['c-ip']; XFF = $col['cs(X-Forwarded-For)']; Method = $col['cs-method']
      UriStem = (Short $col['cs-uri-stem'] 300); Query = (Short $col['cs-uri-query'] 300); Status = $col['sc-status']; TimeTaken = $col['time-taken']
      UserAgent = (Short $col['cs(User-Agent)'] 150); Rules = ($rules -join '; '); HighRisk = $hr; Line = (Short $line 600) }
  } })
Save-Csv $iisHits 'iis_exploit_lines'
foreach ($r in $IisRules) {
  $h = @($iisHits | Where-Object { ($_.Rules -split '; ') -contains $r[0] }); if (-not $h.Count) { continue }
  $ok = @($h | Where-Object { [string]$_.Status -match '^2' })
  $ips = (@($h | ForEach-Object { $_.ClientIP } | Select-Object -Unique) | Select-Object -First 8) -join ', '
  $first = @($h | Sort-Object Date, Time)[0]; $txt = "$($r[0]): $($h.Count) lines, $($ok.Count) answered 2xx; first $($first.Date) $($first.Time) UTC; IPs: $ips"
  if ($r[2] -and $ok.Count) { Add-Finding 'HIGH' 'IIS exploitation (2xx)' $txt } elseif ($r[2] -or $ok.Count) { Add-Finding 'MEDIUM' 'IIS attack attempts' $txt }
}
$sn = @($iisHits | Where-Object { $_.Rules -match '8\.3 short-name' -and [string]$_.Status -eq '404' -and $_.ClientIP })
if ($sn.Count) {
  $snIps = @($sn | ForEach-Object { $_.ClientIP } | Select-Object -Unique | Select-Object -First 200)
  $ipRx = '\s(' + (($snIps | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\s'
  $p206 = @(foreach ($f in $iisFiles) { Select-String -LiteralPath $f.FullName -Pattern $ipRx | Where-Object { $_.Line -match '\s206\s\d+\s\d+' } })
  foreach ($ip in $snIps) {
    $hit = @($p206 | Where-Object { $_.Line -match ('\s' + [regex]::Escape($ip) + '\s') })
    $exist = @($sn | Where-Object { $_.ClientIP -eq $ip -and $_.Line -match '\s404\s\d+\s0\s' } | ForEach-Object { $_.UriStem } | Select-Object -Unique) -join ', '
    if ($hit.Count) { Add-Finding 'HIGH' 'iis2bleed pattern (CVE-2026-145705)' "$ip : $(@($sn | Where-Object { $_.ClientIP -eq $ip }).Count) short-name 404s (existing: $exist) then $($hit.Count) x 206 - possible HTTP.sys memory leak of web.config / machineKey. Check OS is in the affected list, HTTP/2 use, and rotate keys" }
  }
}
$man = Rows 'iis_logs\manifest.csv'
if (@($man | Where-Object { $_.Copied -like 'SKIPPED*' }).Count) { Add-Finding 'MEDIUM' 'IIS logs not all collected' "$(@($man | Where-Object { $_.Copied -like 'SKIPPED*' }).Count) log files skipped by the size cap (iis_logs\manifest.csv)" }

# ----------------------------------------------------------------- 11. SQL Server
Step '11. SQL Server logs'
$sqlHits = @(foreach ($f in @(Get-ChildItem (C 'sql') -File -ErrorAction SilentlyContinue)) {
  foreach ($ln in @(Get-Content -LiteralPath $f.FullName)) { if ($ln -match '(?i)BACKUP DATABASE|Database backed up|xp_cmdshell|Configuration option|Ole Automation|clr enabled|Login succeeded for user ''sa''') { [pscustomobject]@{ File = $f.Name; Line = $ln } } } })
Save-Csv $sqlHits 'sql_errorlog_hits'
foreach ($s in $sqlHits) {
  if ($s.Line -match '(?i)xp_cmdshell|Ole Automation|clr enabled') { Add-Finding 'HIGH' 'SQL config change' (Short $s.Line 200) }
  elseif ($s.Line -match '(?i)Database backed up' -and $s.Line.Length -ge 19) { $dt = $null; try { $dt = [datetime]::Parse($s.Line.Substring(0, 19), $Inv) } catch { }
    if ($dt -and $dt -ge $Since) { $db = [regex]::Match($s.Line, 'Database: ([^,]+)').Groups[1].Value; $dest = [regex]::Match($s.Line, "\{'([^']+)'\}").Groups[1].Value
      Add-Finding 'MEDIUM' 'SQL backup in window' "$($s.Line.Substring(0, 19)) db=$db -> $dest (expected job? who ran it?)" } }
}

# ----------------------------------------------------------------- summary
Step 'Summary'
$rank = @{ 'HIGH' = 0; 'MEDIUM' = 1; 'INFO' = 2 }
$sorted = @($Findings | Sort-Object @{ Expression = { $rank[$_.Severity] } }, Category)
Save-Csv $sorted 'FINDINGS'
$nH = @($Findings | Where-Object { $_.Severity -eq 'HIGH' }).Count; $nM = @($Findings | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
@(
  "IR analysis v$AnalyzerVersion - host $($Meta['ComputerName']) - collected $($Meta['CollectedAtLocal']) (host local, UTC offset $Off min) - analysed $(Get-Date)"
  "Window: since $($SinceUtcDt.ToString('yyyy-MM-dd HH:mm')) UTC   collector v$($Meta['CollectorVersion'])   admin: $($Meta['IsAdmin'])"
  "IOC: $($IocIp.Count) IP, $($IocString.Count) strings, $($IocHashes.Count) hashes from $(if ($IocFile) { $IocFile } else { '(none)' })"
  "HIGH: $nH   MEDIUM: $nM"
  ''
  ($sorted | Format-Table Severity, Category, Detail -AutoSize -Wrap | Out-String -Width 300)
  'No findings does not prove the host is clean: IIS logs omit POST bodies and many hosts lack process-creation'
  'auditing. Binaries were not copied by the collector, so their content was only checked by hash. Correlate with'
  'EDR telemetry and firewall/proxy logs.'
) | Out-File (Join-Path $OutDir 'summary.txt') -Encoding UTF8
Write-Host "`nHIGH: $nH   MEDIUM: $nM" -ForegroundColor $(if ($nH) { 'Red' } else { 'Green' })
Write-Host "Results: $OutDir" -ForegroundColor Green
if ($DbgWriter) { $DbgWriter.Close() }
