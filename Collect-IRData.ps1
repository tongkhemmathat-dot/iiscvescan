<#
.SYNOPSIS
  Read-only evidence collector for Windows / IIS hosts (stage 1 of 2).
  It only gathers raw data: system facts, event logs, IIS logs and configuration, file listings with hashes,
  scheduled tasks, services, autostart entries, accounts, processes, network state.
  It contains no detection logic. Run Analyze-IRData.ps1 on the analyst machine to evaluate the output.

  Compatible: Windows 7 / Server 2008 R2 and newer, Windows PowerShell 2.0 - 5.1 and PowerShell 7+,
  any OS language, 32- or 64-bit PowerShell, with or without IIS / SQL Server.

.DESCRIPTION
  Changes nothing on the host. Writes only the output folder and a zip:
    C:\IR_Collect_<HOST>_<yyyyMMdd_HHmmss>\  and  .zip

  The output contains internal data (configuration files incl. web.config, logs, account names).
  Handle it as confidential incident data.

  Easiest: right-click run_collect.cmd -> Run as administrator.
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Collect-IRData.ps1                    (last 3 days)
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Collect-IRData.ps1 -SinceUtc "2026-12-07 00:00"

.PARAMETER Days         Window = last N days (default 3). Ignored when -SinceUtc is given.
.PARAMETER SinceUtc     Window start in UTC, e.g. "2026-12-07 00:00".
.PARAMETER IisLogDays   Days of raw IIS / HTTPERR logs to copy (default = window; 0 = none).
.PARAMETER MaxIisLogMB  Size cap for copied IIS logs (default 2048, newest first).
.PARAMETER IisLogDir    Extra IIS log folders.
.PARAMETER AllDrives    List changed files on every fixed drive (slower).
.PARAMETER NoWebContent Do not copy web-root script/config files (only list and hash them).
.PARAMETER OutDir       Output folder.
#>
param(
  [int]$Days = 3,
  [string]$SinceUtc = '',
  [int]$IisLogDays = -1,
  [int]$MaxIisLogMB = 2048,
  [string[]]$IisLogDir = @(),
  [string]$OutDir = '',
  [switch]$AllDrives,
  [switch]$SkipUserProfiles,
  [switch]$NoWebContent,
  [int]$MaxCopyMB = 5
)
$CollectorVersion = '2.0.0'   # https://github.com/tongkhemmathat-dot/iiscvescan

# ----------------------------------------------------------------- bootstrap
$IisLogDir = @($IisLogDir | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($Days -lt 1) { $Days = 1 }
if ($SinceUtc) {
  try { $SinceUtcDt = [datetime]::Parse($SinceUtc, [Globalization.CultureInfo]::InvariantCulture) } catch { Write-Host "Bad -SinceUtc '$SinceUtc' (use yyyy-MM-dd HH:mm)" -ForegroundColor Red; exit 2 }
} else { $SinceUtcDt = (Get-Date).ToUniversalTime().AddDays(-$Days) }
if ($IisLogDays -lt 0) { $IisLogDays = [int][math]::Max($Days, [math]::Ceiling(((Get-Date).ToUniversalTime() - $SinceUtcDt).TotalDays - 0.01)) }

# 32-bit PowerShell on 64-bit Windows sees a redirected System32 / registry: relaunch 64-bit
if ($env:PROCESSOR_ARCHITEW6432 -and [IntPtr]::Size -eq 4) {
  $ps64 = "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe"
  if (Test-Path $ps64) {
    Write-Host 'Relaunching in 64-bit PowerShell...'
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $MyInvocation.MyCommand.Path, '-SinceUtc', $SinceUtcDt.ToString('yyyy-MM-dd HH:mm:ss'),
           '-IisLogDays', $IisLogDays, '-MaxIisLogMB', $MaxIisLogMB, '-MaxCopyMB', $MaxCopyMB)
    if ($IisLogDir.Count) { $a += @('-IisLogDir', ($IisLogDir -join ',')) }
    if ($OutDir) { $a += @('-OutDir', $OutDir) }
    if ($AllDrives) { $a += '-AllDrives' }
    if ($SkipUserProfiles) { $a += '-SkipUserProfiles' }
    if ($NoWebContent) { $a += '-NoWebContent' }
    & $ps64 $a
    exit $LASTEXITCODE
  }
}

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$MaximumErrorCount     = 10000
$RunStart = Get-Date
if (-not $OutDir) { $OutDir = "$env:SystemDrive\IR_Collect_$($env:COMPUTERNAME)_$(Get-Date -Format yyyyMMdd_HHmmss)" }
$Since = [datetime]::SpecifyKind($SinceUtcDt, 'Utc').ToLocalTime()
foreach ($d in @('meta', 'iis', 'webroot', 'tempaspnet', 'files', 'persistence', 'live', 'exec', 'evtx', 'iis_logs', 'sql', 'collector')) { $null = New-Item -ItemType Directory -Force -Path (Join-Path $OutDir $d) }
$Transcript = $false
try { Start-Transcript -Path (Join-Path $OutDir 'collector\console.log') -ErrorAction Stop | Out-Null; $Transcript = $true } catch { }
$Error.Clear()
$SelfPath = $MyInvocation.MyCommand.Path

# ----------------------------------------------------------------- helpers (PS 2.0 safe)
function Obj { $o = New-Object PSObject; for ($i = 0; $i -lt $args.Count; $i += 2) { Add-Member -InputObject $o -MemberType NoteProperty -Name $args[$i] -Value $args[$i + 1] }; $o }
function D($v) { if ($v -is [datetime]) { return $v.ToString('yyyy-MM-ddTHH:mm:ss') }; ''}   # host-local time, ISO, culture independent
$HasWmiCmd = [bool](Get-Command Get-WmiObject -ErrorAction SilentlyContinue)
function Get-Wmi([string]$Class, [string]$Filter = '', [string]$Namespace = 'root\cimv2') {
  $p = @{ Namespace = $Namespace; ErrorAction = 'SilentlyContinue' }; if ($Filter) { $p['Filter'] = $Filter }
  if ($HasWmiCmd) { Get-WmiObject -Class $Class @p } else { Get-CimInstance -ClassName $Class @p }
}
function To-Date($v) {
  if ($v -is [datetime]) { return $v }
  if ($v -is [string] -and $v.Length -ge 14) { try { return [Management.ManagementDateTimeConverter]::ToDateTime($v) } catch { } }
  $null
}
$DbgWriter = $null
try { $DbgWriter = New-Object IO.StreamWriter((Join-Path $OutDir 'collector\debug.log'), $true, [Text.Encoding]::UTF8); $DbgWriter.AutoFlush = $true } catch { }
$script:StepName = 'bootstrap'; $script:StepStart = Get-Date
$StepTimes = New-Object System.Collections.ArrayList
function Dbg([string]$m) { if ($DbgWriter) { try { $DbgWriter.WriteLine(('{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss.fff'), $script:StepName, $m)) } catch { } } }
function Save-Csv($Obj, [string]$Rel) { $rows = @($Obj | Where-Object { $_ }); if ($rows.Count) { $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir $Rel) }; Dbg "$Rel : $($rows.Count) rows" }
$ErrFile = Join-Path $OutDir 'collector\errors.log'
$script:FsErr = @{}; $script:Pruned = @{}
function Flush-Errors {
  $lines = @()
  foreach ($k in $script:FsErr.Keys) { $lines += ('{0,6} x file-system {1}' -f $script:FsErr[$k], $k) }
  $script:FsErr = @{}
  if ($Error.Count) {
    $items = @($Error); [array]::Reverse($items)
    $g = @($items | ForEach-Object { $m = ''; try { $m = $_.Exception.Message } catch { }; $w = ''; try { $w = "line $($_.InvocationInfo.ScriptLineNumber)" } catch { }
      ((($m -replace "'[A-Za-z]:\\[^']*'", "'<path>'") -replace '\s+', ' ') + ' || ' + $w) } | Group-Object | Sort-Object Count -Descending)
    foreach ($x in $g) { $lines += ('{0,6} x {1}' -f $x.Count, $x.Name) }
    $Error.Clear()
  }
  if ($lines.Count) { @("##### step: $($script:StepName)") + $lines | Out-File -FilePath $ErrFile -Append -Encoding UTF8 }
}
function Step([string]$t) {
  Flush-Errors
  if ($script:Pruned.Count) { foreach ($k in $script:Pruned.Keys) { Dbg "pruned (not listed): $k" }; $script:Pruned = @{} }
  [void]$StepTimes.Add((Obj 'Step' $script:StepName 'Seconds' ([math]::Round(((Get-Date) - $script:StepStart).TotalSeconds, 1))))
  $script:StepName = $t; $script:StepStart = Get-Date
  Write-Host "=== $t   [$(Get-Date -Format HH:mm:ss)]" -ForegroundColor Cyan
}
# folders never descended into (huge, OS-owned)
$PruneRx = '(?i)^[A-Z]:\\(ProgramData\\Microsoft\\Windows\\Containers|ProgramData\\Docker|Windows\\WinSxS|ProgramData\\Microsoft\\Windows Defender\\Definition Updates|ProgramData\\Package Cache|Windows\\SoftwareDistribution|Windows\\assembly|Windows\\Installer|System Volume Information)$'
function Get-Files([string]$Path, [int]$MaxDepth = 100) {   # .NET walker: fast, skips reparse points, counts access errors
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
  $e0 = $Error.Count
  $stack = New-Object System.Collections.Stack
  $stack.Push(@((New-Object IO.DirectoryInfo $Path), 0))
  while ($stack.Count -gt 0) {
    $item = $stack.Pop(); $di = $item[0]; $depth = $item[1]
    try { foreach ($f in $di.GetFiles()) { $f } } catch { $t = $_.Exception.GetType().Name; $script:FsErr[$t] = 1 + [int]$script:FsErr[$t] }
    if ($depth -ge $MaxDepth) { continue }
    $subs = @(); try { $subs = $di.GetDirectories() } catch { $t = $_.Exception.GetType().Name; $script:FsErr[$t] = 1 + [int]$script:FsErr[$t] }
    foreach ($s in $subs) {
      if ($s.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
      if ($s.FullName -match $PruneRx) { $script:Pruned[$s.FullName] = 1; continue }
      $stack.Push(@($s, ($depth + 1)))
    }
  }
  for ($i = $Error.Count - $e0 - 1; $i -ge 0; $i--) { $ex = $Error[$i].Exception; while ($ex -and $ex.InnerException) { $ex = $ex.InnerException }
    if ($ex -is [UnauthorizedAccessException] -or $ex -is [IO.IOException] -or $ex -is [Security.SecurityException]) { $Error.RemoveAt($i) } }
}
function Get-Sha256([string]$Path) {
  $s = $null
  try {
    $s = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { $alg = New-Object Security.Cryptography.SHA256CryptoServiceProvider } catch { $alg = [Security.Cryptography.SHA256]::Create() }
    ([BitConverter]::ToString($alg.ComputeHash($s))) -replace '-', ''
  } catch { if ($Error.Count) { $Error.RemoveAt(0) }; '' } finally { if ($s) { $s.Close() } }
}
$SigCache = @{}
function Get-Sig([string]$Path) {
  if ($SigCache.ContainsKey($Path)) { return $SigCache[$Path] }
  $r = @('Unknown', '')
  try { $g = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop; $subj = ''; if ($g.SignerCertificate) { $subj = $g.SignerCertificate.Subject }; $r = @([string]$g.Status, $subj) } catch { if ($Error.Count) { $Error.RemoveAt(0) } }
  $SigCache[$Path] = $r; $r
}
function Copy-Raw([string]$Src, [string]$Dst) {   # reads files that are open for writing (logs)
  $in = $null; $out = $null
  try {
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $Dst)
    $in = [IO.File]::Open($Src, 'Open', 'Read', 'ReadWrite'); $out = [IO.File]::Create($Dst)
    $buf = New-Object byte[] 1048576; while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) { $out.Write($buf, 0, $n) }
    $out.Close(); $out = $null; [IO.File]::SetLastWriteTime($Dst, (Get-Item -LiteralPath $Src -Force).LastWriteTime); $true
  } catch { if ($Error.Count) { $Error.RemoveAt(0) }; $false } finally { if ($in) { $in.Close() }; if ($out) { $out.Close() } }
}
# indexed copies (avoids long paths): <area>\content\<00001>_<name>, mapping in <area>\content_map.csv
$CopyMaps = @{}
function Copy-Ev([string]$Src, [string]$Area) {
  if (-not $CopyMaps.ContainsKey($Area)) { $CopyMaps[$Area] = New-Object System.Collections.ArrayList }
  $idx = $CopyMaps[$Area].Count + 1
  $name = [IO.Path]::GetFileName($Src); if ($name.Length -gt 80) { $name = $name.Substring($name.Length - 80) }
  $rel = "$Area\content\{0:D5}_{1}" -f $idx, $name
  $ok = Copy-Raw $Src (Join-Path $OutDir $rel)
  if ($ok) { [void]$CopyMaps[$Area].Add((Obj 'Index' $idx 'Source' $Src 'Copy' $rel)) }
}
$PeExt = @('.exe', '.dll', '.sys', '.scr', '.msi', '.cpl', '.ocx')
$ScriptExt = @('.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf', '.wsh')
$WebExt = @('.aspx', '.ashx', '.asmx', '.asp', '.asa', '.cer', '.cshtml', '.vbhtml', '.svc', '.soap', '.config', '.php', '.jsp', '.jspx')
$ArcExt = @('.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.cab', '.bak', '.sql', '.mdf', '.ldf', '.bacpac', '.pst', '.kdbx', '.dmp')
$HashDirRx = '(?i)\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public|PerfLogs|inetpub|temp|tmp)\\'
function File-Row($f, [bool]$WithSig) {
  $ext = $f.Extension.ToLower(); $hash = ''; $sig = @('', '')
  if (((($PeExt + $ScriptExt + $WebExt + $ArcExt) -contains $ext) -and $f.Length -lt 300MB) -or ($f.Length -lt 20MB -and $f.FullName -match $HashDirRx)) { $hash = Get-Sha256 $f.FullName }
  if ($WithSig -and ($PeExt -contains $ext)) { $sig = Get-Sig $f.FullName }
  Obj 'Path' $f.FullName 'Size' $f.Length 'Created' (D $f.CreationTime) 'Modified' (D $f.LastWriteTime) 'Accessed' (D $f.LastAccessTime) 'Ext' $ext 'SigStatus' $sig[0] 'Signer' $sig[1] 'SHA256' $hash
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "IR collector v$CollectorVersion on $env:COMPUTERNAME | since $($Since.ToString('yyyy-MM-dd HH:mm')) local ($($SinceUtcDt.ToString('yyyy-MM-dd HH:mm')) UTC)" -ForegroundColor Green
Write-Host "Output: $OutDir" -ForegroundColor Green
if (-not $IsAdmin) { Write-Warning 'Not running as Administrator: Security log, other users and protected folders will be missing. Re-run elevated.' }

# ----------------------------------------------------------------- 1. system facts
Step '1. System facts'
$os = @(Get-Wmi Win32_OperatingSystem)[0]; $cs = @(Get-Wmi Win32_ComputerSystem)[0]
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ips = @(Get-Wmi Win32_NetworkAdapterConfiguration 'IPEnabled=True' | ForEach-Object { $_.IPAddress } | Where-Object { $_ -and $_ -notmatch ':' })
$swDll = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"; if (-not (Test-Path $swDll)) { $swDll = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" }
$sw = Get-Item $swDll; $swv = ''; if ($sw) { $vi = $sw.VersionInfo; $swv = '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart }
$hs = Get-Item "$env:windir\System32\drivers\http.sys"
$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$sblK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; $sbl = ''; if (Test-Path $sblK) { $sbl = [string](Get-ItemProperty $sblK).EnableScriptBlockLogging }
$pclK = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; $pcl = ''; if (Test-Path $pclK) { $pcl = [string](Get-ItemProperty $pclK).ProcessCreationIncludeCmdLine_Enabled }
$agK = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'; $agN = 0; if (Test-Path $agK) { $agN = @(Get-ChildItem $agK).Count }
$appHost = "$env:windir\System32\inetsrv\config\applicationHost.config"; $ah = $null; if (Test-Path $appHost) { $ah = Get-Item $appHost }
$facts = @(
  @('CollectorVersion', $CollectorVersion), @('CollectorPath', $SelfPath), @('OutDir', $OutDir), @('ComputerName', $env:COMPUTERNAME), @('Domain', $cs.Domain), @('DomainRole', $cs.DomainRole),
  @('OSCaption', $os.Caption), @('OSVersion', $os.Version), @('OSArchitecture', $os.OSArchitecture), @('ProductType', $os.ProductType),
  @('CurrentBuild', $cv.CurrentBuildNumber), @('UBR', $cv.UBR), @('LastBoot', (D (To-Date $os.LastBootUpTime))),
  @('CollectedAtLocal', (D $RunStart)), @('CollectedAtUtc', $RunStart.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')),
  @('UtcOffsetMinutes', [int][TimeZoneInfo]::Local.GetUtcOffset($RunStart).TotalMinutes), @('TimeZone', [TimeZoneInfo]::Local.Id),
  @('Culture', [Threading.Thread]::CurrentThread.CurrentCulture.Name), @('PSVersion', [string]$PSVersionTable.PSVersion), @('IsAdmin', $IsAdmin),
  @('IPv4', ($ips -join ', ')), @('DotNet4Release', (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release),
  @('SystemWebPath', $swDll), @('SystemWebVersion', $swv), @('SystemWebModified', (D $sw.LastWriteTime)),
  @('HttpSysVersion', $hs.VersionInfo.FileVersion), @('EnableHttp2Tls', [string]$hp.EnableHttp2Tls), @('EnableHttp2Cleartext', [string]$hp.EnableHttp2Cleartext), @('EnableHttp3', [string]$hp.EnableHttp3),
  @('ScriptBlockLogging', $sbl), @('ProcessCreationCmdLine', $pcl), @('AutoGenKeysSubkeys', $agN),
  @('IisInstalled', [bool]$ah), @('AppHostModified', (D $ah.LastWriteTime)),
  @('SinceUtc', $SinceUtcDt.ToString('yyyy-MM-ddTHH:mm:ss')), @('SinceLocal', (D $Since)), @('Days', $Days), @('IisLogDays', $IisLogDays), @('AllDrives', [bool]$AllDrives), @('SkipUserProfiles', [bool]$SkipUserProfiles)
)
Save-Csv @($facts | ForEach-Object { Obj 'Key' $_[0] 'Value' ([string]$_[1]) }) 'meta\host.csv'
Save-Csv @(Get-HotFix | ForEach-Object { Obj 'HotFixID' $_.HotFixID 'Description' $_.Description 'InstalledOn' (D (To-Date $_.InstalledOn)) }) 'meta\hotfixes.csv'
if ($IsAdmin) { & auditpol.exe /get /category:* 2>$null | Out-File (Join-Path $OutDir 'meta\auditpol.txt') -Encoding UTF8 }
& fsutil.exe 8dot3name query $env:SystemDrive 2>$null | Out-File (Join-Path $OutDir 'meta\8dot3.txt') -Encoding UTF8
$fixed = @(Get-Wmi Win32_LogicalDisk 'DriveType=3' | ForEach-Object { $_.DeviceID })
Save-Csv @(Get-Wmi Win32_LogicalDisk 'DriveType=3' | ForEach-Object { Obj 'Drive' $_.DeviceID 'SizeGB' ([math]::Round($_.Size / 1GB, 1)) 'FreeGB' ([math]::Round($_.FreeSpace / 1GB, 1)) 'FS' $_.FileSystem }) 'meta\disks.csv'

# ----------------------------------------------------------------- 2. IIS configuration
Step '2. IIS configuration'
$WebRoots = @(); $IisLogDirs = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles") + $IisLogDir
if ($ah) {
  foreach ($n in @('applicationHost.config', 'administration.config', 'redirection.config')) { $p = "$env:windir\System32\inetsrv\config\$n"; if (Test-Path $p) { $null = Copy-Raw $p (Join-Path $OutDir "iis\$n") } }
  $cfg = $null; try { $cfg = [xml][IO.File]::ReadAllText($appHost) } catch { }
  if ($cfg) {
    $vrows = @(foreach ($vd in @($cfg.SelectNodes('//sites/site/application/virtualDirectory'))) {
      $p = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
      if ($p -and -not ($WebRoots -contains $p)) { $WebRoots += $p }
      Obj 'Site' $vd.ParentNode.ParentNode.GetAttribute('name') 'App' $vd.ParentNode.GetAttribute('path') 'VPath' $vd.GetAttribute('path') 'PhysicalPath' $p 'Exists' (Test-Path -LiteralPath $p) })
    Save-Csv $vrows 'iis\webroots.csv'
    foreach ($lf in @($cfg.SelectNodes('//logFile[@directory]'))) { $IisLogDirs += [Environment]::ExpandEnvironmentVariables($lf.GetAttribute('directory')) }
    Save-Csv @(foreach ($m in @($cfg.SelectNodes('//globalModules/add'))) {
      $img = [Environment]::ExpandEnvironmentVariables($m.GetAttribute('image')); $sig = Get-Sig $img; $it = Get-Item -LiteralPath $img
      Obj 'Name' $m.GetAttribute('name') 'Image' $img 'SigStatus' $sig[0] 'Signer' $sig[1] 'Modified' (D $it.LastWriteTime) 'SHA256' (Get-Sha256 $img) }) 'iis\global_modules.csv'
  }
} else { Write-Host '  IIS not installed' }

# ----------------------------------------------------------------- 3. web roots
Step '3. Web roots'
$wrows = New-Object System.Collections.ArrayList
foreach ($r in $WebRoots) {
  foreach ($f in @(Get-Files $r)) {
    $ext = $f.Extension.ToLower(); $isWeb = $WebExt -contains $ext
    $h = ''; if ($isWeb) { $h = Get-Sha256 $f.FullName }
    [void]$wrows.Add((Obj 'Root' $r 'Path' $f.FullName 'Size' $f.Length 'Created' (D $f.CreationTime) 'Modified' (D $f.LastWriteTime) 'Ext' $ext 'SHA256' $h))
    if ($isWeb -and -not $NoWebContent -and $f.Length -le $MaxCopyMB * 1MB) { Copy-Ev $f.FullName 'webroot' }
  }
}
Save-Csv $wrows 'webroot\files.csv'

# ----------------------------------------------------------------- 4. ASP.NET compilation cache
Step '4. Temporary ASP.NET Files'
$trows = New-Object System.Collections.ArrayList
foreach ($t in @(Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Force | Where-Object { $_.PSIsContainer })) {
  foreach ($f in @(Get-Files $t.FullName)) {
    $inWin = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
    [void]$trows.Add((Obj 'Path' $f.FullName 'Size' $f.Length 'Created' (D $f.CreationTime) 'Modified' (D $f.LastWriteTime) 'InWindow' $inWin 'SHA256' $(if ($inWin) { Get-Sha256 $f.FullName } else { '' })))
    if ($inWin -and $f.Length -le $MaxCopyMB * 1MB) { Copy-Ev $f.FullName 'tempaspnet' }
  }
}
Save-Csv $trows 'tempaspnet\files.csv'

# ----------------------------------------------------------------- 5. file system
Step '5. Changed files'
$ScanDirs = @("$env:ProgramData", "$env:windir\Temp", "$env:SystemDrive\Users", "$env:SystemDrive\temp", "$env:SystemDrive\tmp", "$env:SystemDrive\PerfLogs",
              "$env:SystemDrive\inetpub", "$env:SystemDrive\`$Recycle.Bin", "$env:windir\System32\Tasks", "$env:windir\Tasks", "$env:windir\System32\inetsrv",
              "$env:windir\SysWOW64\inetsrv", "$env:windir\ServiceProfiles") + $WebRoots
$top = @(foreach ($dv in $fixed) { Get-ChildItem "$dv\" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { Obj 'Path' $_.FullName 'Created' (D $_.CreationTime) 'Modified' (D $_.LastWriteTime) } })
Save-Csv $top 'files\top_folders.csv'
if ($AllDrives) { $ScanDirs = @($fixed | ForEach-Object { "$_\" }) }
else { foreach ($x in $top) { if ($x.Created -ge (D $Since) -and $x.Path -ne $OutDir) { $ScanDirs += $x.Path } } }
if ($SkipUserProfiles) { $ScanDirs = @($ScanDirs | Where-Object { $_ -ne "$env:SystemDrive\Users" }) }
$ScanDirs = @($ScanDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
Dbg "scan dirs: $($ScanDirs -join ' | ')"
$crows = New-Object System.Collections.ArrayList; $seen = @{}
foreach ($dir in $ScanDirs) {
  Write-Host "  listing $dir"; $t0 = Get-Date; $n = 0
  foreach ($f in @(Get-Files $dir)) {
    if (-not ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)) { continue }
    if ($seen.ContainsKey($f.FullName) -or $f.FullName -eq $SelfPath -or $f.FullName.StartsWith($OutDir)) { continue }
    $seen[$f.FullName] = 1; $n++
    [void]$crows.Add((File-Row $f $true))
    $ext = $f.Extension.ToLower()
    if ((($ScriptExt + $WebExt) -contains $ext) -and $f.Length -le 1MB) { Copy-Ev $f.FullName 'files' }
  }
  Dbg ("list '{0}': {1} changed ({2:N1}s)" -f $dir, $n, ((Get-Date) - $t0).TotalSeconds)
}
Save-Csv $crows 'files\changed.csv'
# fixed locations listed regardless of date
$locs = @(@("$env:windir\Temp", 1), @("$env:ProgramData", 2), @("$env:SystemDrive\Users\Public", 2), @("$env:SystemDrive\inetpub", 6),
          @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup", 0)) + @($WebRoots | ForEach-Object { ,@($_, 6) })
Save-Csv @(foreach ($l in $locs) { foreach ($f in @(Get-Files $l[0] $l[1])) {
  Obj 'Path' $f.FullName 'Size' $f.Length 'Created' (D $f.CreationTime) 'Modified' (D $f.LastWriteTime) 'SHA256' $(if ($f.Length -lt 20MB -and $f.FullName -match '(?i)\\Windows\\Temp\\') { Get-Sha256 $f.FullName } else { '' }) } }) 'files\locations.csv'
# executables inventory (depth-limited)
$invDirs = @("$env:ProgramData", "$env:SystemDrive\Users", "$env:windir\Temp", "$env:SystemDrive\temp", "${env:ProgramFiles}", "${env:ProgramFiles(x86)}") + @($fixed | Where-Object { $_ -ne $env:SystemDrive } | ForEach-Object { "$_\" })
Save-Csv @(foreach ($d in ($invDirs | Where-Object { $_ } | Select-Object -Unique)) { Get-Files $d 4 | Where-Object { $_.Extension -eq '.exe' } | ForEach-Object { Obj 'Path' $_.FullName 'Size' $_.Length 'Created' (D $_.CreationTime) 'Modified' (D $_.LastWriteTime) } }) 'files\exe_inventory.csv'

# ----------------------------------------------------------------- 6. autostart and accounts
Step '6. Autostart, accounts'
$taskRoot = "$env:windir\System32\Tasks"
Save-Csv @(foreach ($f in @(Get-Files $taskRoot)) { Copy-Ev $f.FullName 'persistence'; Obj 'Task' $f.FullName.Substring($taskRoot.Length) 'Created' (D $f.CreationTime) 'Modified' (D $f.LastWriteTime) 'Index' $CopyMaps['persistence'].Count }) 'persistence\tasks.csv'
Save-Csv @(foreach ($s in @(Get-Wmi Win32_Service)) { Obj 'Name' $s.Name 'Display' $s.DisplayName 'State' $s.State 'Start' $s.StartMode 'Account' $s.StartName 'Path' $s.PathName }) 'persistence\services.csv'
$runKeys = @('SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
             'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
$roots = @('HKLM:') + @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-(18|21-[\d-]+)$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
$auto = @(foreach ($r in $roots) { foreach ($k in $runKeys) { if (Test-Path -Path "$r\$k") { $p = Get-ItemProperty -Path "$r\$k"
  foreach ($pr in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { Obj 'Type' 'Run' 'Key' "$r\$k" 'Name' $pr.Name 'Value' ([string]$pr.Value) } } } })
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$auto += Obj 'Type' 'Winlogon' 'Key' 'HKLM\...\Winlogon' 'Name' 'Userinit' 'Value' ([string]$wl.Userinit)
$auto += Obj 'Type' 'Winlogon' 'Key' 'HKLM\...\Winlogon' 'Name' 'Shell' 'Value' ([string]$wl.Shell)
$auto += Obj 'Type' 'AppInit' 'Key' 'HKLM\...\Windows' 'Name' 'AppInit_DLLs' 'Value' ([string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows').AppInit_DLLs)
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) { $dbg = (Get-ItemProperty $k.PSPath).Debugger; if ($dbg) { $auto += Obj 'Type' 'IFEO' 'Key' $k.Name 'Name' 'Debugger' 'Value' $dbg } }
foreach ($d in @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + @(Get-ChildItem "$env:SystemDrive\Users" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })) {
  foreach ($f in @(Get-Files $d 0 | Where-Object { $_.Name -ne 'desktop.ini' })) { $auto += Obj 'Type' 'StartupFolder' 'Key' $d 'Name' $f.Name 'Value' ("created " + (D $f.CreationTime) + " modified " + (D $f.LastWriteTime)) } }
Save-Csv $auto 'persistence\autoruns.csv'
$wmi = @()
$wmi += @(Get-Wmi __EventFilter '' 'root\subscription' | ForEach-Object { Obj 'Type' 'Filter' 'Name' $_.Name 'Detail' $_.Query })
$wmi += @(Get-Wmi CommandLineEventConsumer '' 'root\subscription' | ForEach-Object { Obj 'Type' 'CmdConsumer' 'Name' $_.Name 'Detail' $_.CommandLineTemplate })
$wmi += @(Get-Wmi ActiveScriptEventConsumer '' 'root\subscription' | ForEach-Object { Obj 'Type' 'ScriptConsumer' 'Name' $_.Name 'Detail' $_.ScriptText })
Save-Csv $wmi 'persistence\wmi.csv'
Save-Csv @(foreach ($kind in @('Paths', 'Processes', 'Extensions', 'IpAddresses')) { foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions')) {
  $k = "$root\$kind"; if (Test-Path $k) { $p = Get-ItemProperty $k; foreach ($pr in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { Obj 'Source' $k 'Type' $kind 'Value' $pr.Name } } } }) 'persistence\defender_exclusions.csv'
if ($cs.DomainRole -lt 4) {
  $comp = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
  Save-Csv @(foreach ($u in @($comp.psbase.Children | Where-Object { $_.psbase.SchemaClassName -eq 'User' })) {
    $flags = 0; try { $flags = [int]$u.UserFlags.Value } catch { }
    $age = 0; try { $age = [int]$u.PasswordAge.Value } catch { }
    $pwSet = ''; if ($age -gt 0) { $pwSet = D ((Get-Date).AddSeconds(-$age)) }
    $last = ''; try { $lv = $u.LastLogin.Value; if ($lv -is [datetime]) { $last = D $lv } } catch { }
    Obj 'Name' ([string]$u.Name.Value) 'Enabled' (-not ($flags -band 2)) 'PasswordLastSet' $pwSet 'LastLogon' $last 'Description' ([string]$u.Description.Value) }) 'persistence\users.csv'
  $admGroup = @(Get-Wmi Win32_Group "LocalAccount=True AND SID='S-1-5-32-544'")[0]
  if ($admGroup) { $g = [ADSI]"WinNT://$env:COMPUTERNAME/$($admGroup.Name),group"
    Save-Csv @($g.psbase.Invoke('Members') | ForEach-Object { Obj 'Member' ($_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)) }) 'persistence\admins.csv' }
}

# ----------------------------------------------------------------- 7. live state
Step '7. Processes and network'
$procs = @(Get-Wmi Win32_Process); $byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
Save-Csv @(foreach ($p in $procs) { $par = $byPid[[int]$p.ParentProcessId]; $pn = ''; if ($par) { $pn = $par.Name }
  $sig = ''; if ($p.ExecutablePath -and $p.ExecutablePath -notmatch '(?i)^[A-Z]:\\Windows\\') { $sig = (Get-Sig $p.ExecutablePath)[0] }
  Obj 'PID' $p.ProcessId 'Name' $p.Name 'Path' $p.ExecutablePath 'CommandLine' $p.CommandLine 'PPID' $p.ParentProcessId 'Parent' $pn 'Created' (D (To-Date $p.CreationDate)) 'Signature' $sig }) 'live\processes.csv'
$conns = @()
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
  $conns = @(Get-NetTCPConnection | ForEach-Object { Obj 'State' ([string]$_.State) 'LocalAddress' $_.LocalAddress 'LocalPort' $_.LocalPort 'RemoteAddress' $_.RemoteAddress 'RemotePort' $_.RemotePort 'PID' ([int]$_.OwningProcess) })
} else {
  $conns = @(netstat.exe -ano | ForEach-Object { if ($_ -match '^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)\s*$') { Obj 'State' $Matches[5] 'LocalAddress' $Matches[1] 'LocalPort' $Matches[2] 'RemoteAddress' $Matches[3] 'RemotePort' $Matches[4] 'PID' ([int]$Matches[6]) } })
}
foreach ($c in $conns) { $pp = $byPid[$c.PID]; Add-Member -InputObject $c NoteProperty Process ([string]$pp.Name); Add-Member -InputObject $c NoteProperty Path ([string]$pp.ExecutablePath) }
Save-Csv $conns 'live\tcp.csv'
if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) { Save-Csv @(Get-DnsClientCache | ForEach-Object { Obj 'Entry' $_.Entry 'Data' $_.Data 'Type' $_.Type }) 'live\dns.csv' }
else { ipconfig.exe /displaydns | Out-File (Join-Path $OutDir 'live\dns.txt') -Encoding UTF8 }
$null = Copy-Raw "$env:windir\System32\drivers\etc\hosts" (Join-Path $OutDir 'live\hosts.txt')
& netsh.exe advfirewall show allprofiles | Out-File (Join-Path $OutDir 'live\firewall_profiles.txt') -Encoding UTF8
foreach ($fw in @(Get-Files "$env:windir\System32\LogFiles\Firewall" 0)) { if ($fw.Length -le 200MB) { $null = Copy-Raw $fw.FullName (Join-Path $OutDir "live\firewall\$($fw.Name)") } }

# ----------------------------------------------------------------- 8. execution traces
Step '8. Execution traces'
Save-Csv @(Get-ChildItem "$env:windir\Prefetch" -Filter *.pf -Force | ForEach-Object { Obj 'Name' $_.Name 'Created' (D $_.CreationTime) 'Modified' (D $_.LastWriteTime) }) 'exec\prefetch.csv'
$bamKeys = @(@('HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings') | Where-Object { Test-Path $_ })
Save-Csv @(foreach ($k in @($bamKeys | ForEach-Object { Get-ChildItem $_ })) { $props = Get-ItemProperty $k.PSPath
  foreach ($pr in @($props.PSObject.Properties)) { if ($pr.Value -is [byte[]] -and $pr.Value.Length -ge 8) { Obj 'SID' $k.PSChildName 'Program' $pr.Name 'LastRun' (D ([datetime]::FromFileTime([BitConverter]::ToInt64($pr.Value, 0)))) } } }) 'exec\bam.csv'
$histDirs = @(Get-ChildItem "$env:SystemDrive\Users" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.FullName }) + @("$env:windir\System32\config\systemprofile") +
            @(Get-ChildItem "$env:windir\ServiceProfiles" -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.FullName })
foreach ($hd in $histDirs) { $h = "$hd\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
  if (Test-Path -LiteralPath $h) { $null = Copy-Raw $h (Join-Path $OutDir ('exec\pshistory_' + ($hd -replace '[:\\ ]', '_') + '.txt')) } }

# ----------------------------------------------------------------- 9. event logs
Step '9. Event logs'
$logs = @('Security', 'System', 'Application', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
          'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Bits-Client/Operational', 'Microsoft-Windows-WMI-Activity/Operational',
          'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
          'Microsoft-Windows-Sysmon/Operational')
Save-Csv @(foreach ($l in $logs) {
  $li = Get-WinEvent -ListLog $l -ErrorAction SilentlyContinue
  if (-not $li) { if ($Error.Count) { $Error.RemoveAt(0) }; Obj 'Log' $l 'Present' $false 'Enabled' '' 'Records' '' 'MaxMB' '' 'Oldest' '' 'Exported' $false; continue }
  $old = @(Get-WinEvent -LogName $l -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue)[0]
  $file = Join-Path $OutDir ('evtx\' + ($l -replace '[/ ]', '_') + '.evtx')
  & wevtutil.exe epl $l $file 2>$null
  Obj 'Log' $l 'Present' $true 'Enabled' $li.IsEnabled 'Records' $li.RecordCount 'MaxMB' ([math]::Round($li.MaximumSizeInBytes / 1MB)) 'Oldest' $(if ($old) { $old.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' } else { '' }) 'Exported' (Test-Path $file) }) 'meta\eventlogs.csv'

# ----------------------------------------------------------------- 10. IIS logs
Step '10. IIS logs'
$cut = (Get-Date).AddDays(-$IisLogDays); if ($Since -lt $cut) { $cut = $Since }
$all = @(foreach ($d in ($IisLogDirs | Select-Object -Unique)) { Get-Files $d | Where-Object { $_.Extension -eq '.log' -and $_.FullName -match '(?i)\\(W3SVC\d+|FTPSVC\d+)\\|\\u_ex\d+|\\ex\d{6}' } })
$all = @($all + @(Get-Files "$env:windir\System32\LogFiles\HTTPERR" 0 | Where-Object { $_.Extension -eq '.log' }) | Sort-Object FullName -Unique)
if ($all.Count) { $o1 = @($all | Sort-Object LastWriteTime)[0]; Dbg "IIS logs on disk: $($all.Count), oldest $($o1.FullName) ($($o1.LastWriteTime))" }
$total = 0
if ($IisLogDays -gt 0) {
  Save-Csv @(foreach ($f in @($all | Where-Object { $_.LastWriteTime -ge $cut } | Sort-Object LastWriteTime -Descending)) {
    $rel = 'iis_logs\' + (Split-Path (Split-Path $f.FullName) -Leaf) + '\' + $f.Name
    if (($total + $f.Length) / 1MB -gt $MaxIisLogMB) { Obj 'Source' $f.FullName 'Copied' 'SKIPPED (size cap)' 'Size' $f.Length 'LastWrite' (D $f.LastWriteTime) 'SHA256' ''; continue }
    $ok = Copy-Raw $f.FullName (Join-Path $OutDir $rel); if ($ok) { $total += $f.Length }
    Obj 'Source' $f.FullName 'Copied' $(if ($ok) { $rel } else { 'FAILED' }) 'Size' $f.Length 'LastWrite' (D $f.LastWriteTime) 'SHA256' $(if ($ok) { Get-Sha256 (Join-Path $OutDir $rel) } else { '' }) }) 'iis_logs\manifest.csv'
}
Write-Host ("  copied {0:N1} MB of IIS logs" -f ($total / 1MB))

# ----------------------------------------------------------------- 11. SQL Server error logs
Step '11. SQL Server logs'
$sqlDirs = @(Get-Wmi Win32_Service | Where-Object { $_.PathName -match 'sqlservr\.exe' } | ForEach-Object { $bin = $_.PathName -replace '^"([^"]+)".*$', '$1' -replace '^(\S+\.exe).*$', '$1'; Join-Path (Split-Path (Split-Path $bin)) 'Log' })
foreach ($d in ($sqlDirs | Select-Object -Unique)) { foreach ($f in @(Get-ChildItem -LiteralPath $d -Force | Where-Object { $_.Name -like 'ERRORLOG*' -and $_.LastWriteTime -ge $Since })) {
  $null = Copy-Raw $f.FullName (Join-Path $OutDir ("sql\" + ((Split-Path (Split-Path $d) -Leaf) -replace '[^\w.-]', '_') + "_" + $f.Name)) } }

# ----------------------------------------------------------------- finish
Step 'End'
foreach ($k in $CopyMaps.Keys) { Save-Csv $CopyMaps[$k] "$k\content_map.csv" }
Save-Csv $StepTimes 'collector\timings.csv'
Flush-Errors
Dbg ("total {0:N1}s" -f ((Get-Date) - $RunStart).TotalSeconds)
if ($DbgWriter) { try { $DbgWriter.Close() } catch { } }
if ($Transcript) { try { Stop-Transcript | Out-Null } catch { } }
$zip = "$OutDir.zip"; $zipped = $false
try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop; [IO.Compression.ZipFile]::CreateFromDirectory($OutDir, $zip); $zipped = $true } catch { }
if (-not $zipped -and (Get-Command Compress-Archive -ErrorAction SilentlyContinue)) { try { Compress-Archive -Path "$OutDir\*" -DestinationPath $zip -Force -ErrorAction Stop; $zipped = $true } catch { } }
Write-Host "`nDone. Folder: $OutDir" -ForegroundColor Green
if ($zipped) { Write-Host "Zip: $zip  -> analyse with Analyze-IRData.ps1 on the analyst machine" -ForegroundColor Green } else { Write-Host 'Zip not created (old .NET): copy the folder instead.' -ForegroundColor Yellow }
