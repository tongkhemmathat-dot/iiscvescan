<#
.SYNOPSIS
  Read-only watch for NemesIIS (CVE-2026-142748) re-exploitation on a production IIS server while it waits to be rebuilt.
  It changes nothing on the server except its own log/state folder (and, with -Install, one scheduled task).

.CHECKS
  1. Patch state of System.Web.dll (fixed 4.7.4152.0 / 4.8.4813.0 / 4.8.9366.0 / 4.8.10011.0) and IIS request-filtering block rules
  2. New compiled payloads in Temporary ASP.NET Files (App_Web_default*, default.aspx.*, App_Web_<name>.aspx.* = webshell)
  3. New / changed .aspx .ashx .asmx .asp .config .dll files in every IIS physical path
  4. IIS W3C log lines since the last run that match NemesIIS patterns (200/500 = ALERT, 404/400 = info)
  5. Known artefacts of this incident (winsvc.exe, ProgramData\b, Temp\W<digits>, o / e / nn.txt output files, cosdjzzt.sys)
  6. Live child processes of w3wp.exe (cmd, powershell, mshta, rundll32, certutil, ...)
  7. Live outbound TCP of w3wp / script hosts to public IPs, and any connection to the incident blocklist
  8. New services (7045) and scheduled tasks since the last run; Defender / CrowdStrike / Trend service state

.USAGE
  Run once (as Administrator):   powershell -NoProfile -ExecutionPolicy Bypass -File .\Watch-NemesIIS.ps1
  First run looks back -LookbackHours (default 24). Later runs look back to the previous run.
  Install hourly task (SYSTEM):  powershell -NoProfile -ExecutionPolicy Bypass -File .\Watch-NemesIIS.ps1 -Install
  Remove the task:               powershell -NoProfile -ExecutionPolicy Bypass -File .\Watch-NemesIIS.ps1 -Uninstall
  Output: C:\IRWatch\watch_<yyyyMMdd>.log, C:\IRWatch\ALERT_<yyyyMMdd_HHmmss>.txt when something is found,
          an Application event (source IRWatch, ID 9001 alert / 9000 ok), and exit code 2 on ALERT, 0 when clean.
  Copy the script to the server (e.g. C:\IRWatch\Watch-NemesIIS.ps1) before -Install: the task runs it from where it is.
#>
param(
  [string]$OutDir = 'C:\IRWatch',
  [int]$LookbackHours = 24,
  [string]$SinceDate = '',      # one-shot scan from a fixed date, e.g. -SinceDate 2026-12-07 (implies -Scan)
  [switch]$Scan,                # one-shot scan of every host: does not read or write state.txt
  [switch]$NoEvent,             # do not write the Application event
  [string]$BlocklistFile = '',
  [switch]$Install,
  [switch]$Uninstall,
  [int]$IntervalMinutes = 60
)
# Compatible with Windows PowerShell 4.0 (Server 2012 R2) and later. Needs .NET 4.5+ and an elevated prompt.
$ErrorActionPreference = 'SilentlyContinue'
$TaskName = 'IR-Watch-NemesIIS'
$ScriptPath = $MyInvocation.MyCommand.Path

# ------------------------------------------------------------------ install / uninstall
if ($Uninstall) { schtasks.exe /Delete /TN $TaskName /F; exit 0 }
if ($Install) {
  $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -OutDir `"$OutDir`""
  if ($BlocklistFile) { $arg += " -BlocklistFile `"$BlocklistFile`"" }
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
  $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) -RepetitionDuration (New-TimeSpan -Days 30)
  $prn = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $prn -Settings $set -Force -ErrorAction Stop | Out-Null
  Write-Host "Installed task '$TaskName' every $IntervalMinutes min (30 days). Logs: $OutDir"
  exit 0
}

# ------------------------------------------------------------------ setup
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Now = Get-Date
$StateFile = Join-Path $OutDir "state_$env:COMPUTERNAME.txt"
$SinceArg = $SinceDate
$Since = $Now.AddHours(-$LookbackHours)
if ($SinceArg) { $Since = [datetime]::Parse($SinceArg); $Scan = $true }
elseif (-not $Scan -and (Test-Path $StateFile)) { $t = Get-Content $StateFile -TotalCount 1; $d = [datetime]::MinValue; if ([datetime]::TryParse($t, [ref]$d)) { $Since = $d.AddMinutes(-5) } }
$Mode = if ($Scan) { 'scan' } else { 'watch' }
$LogFile = Join-Path $OutDir ("{0}_{1}_{2:yyyyMMdd}.log" -f $Mode, $env:COMPUTERNAME, $Now)
$os = Get-CimInstance Win32_OperatingSystem
$OsBuild = [int]$os.BuildNumber
$Alerts = New-Object System.Collections.Generic.List[string]
$Infos = New-Object System.Collections.Generic.List[string]
function Alert([string]$m) { $Alerts.Add($m) }
function Info([string]$m) { $Infos.Add($m) }
function Test-PublicIp([string]$ip) { -not ($ip -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|::|fe80|::1$)') }

# Incident blocklist (priority 1 + 2 from reports\Blocklist_IPs_20261212.txt). -BlocklistFile adds more (one IP per line, '#' comments).
$Block = @('179.43.175.22', '2.57.122.129', '193.56.255.235', '64.81.73.230', '203.147.139.198', '159.65.90.60', '179.43.140.215', '31.57.24.243',
  '134.209.196.5', '134.209.214.41', '178.62.196.82', '107.172.10.154', '45.91.132.49', '185.220.71.125', '178.128.46.165', '43.243.192.91',
  '51.158.203.95', '162.243.114.228', '143.110.248.102', '159.223.33.120', '23.234.91.211', '171.218.196.133', '2.24.107.137', '23.234.113.65',
  '162.35.18.5', '167.99.37.97', '172.245.89.35', '64.225.79.214', '38.91.106.5')
if ($BlocklistFile -and (Test-Path $BlocklistFile)) { $Block += @(Get-Content $BlocklistFile | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' }) }
$Block = @($Block | Select-Object -Unique)

# ------------------------------------------------------------------ 1. patch + request filtering
$sw = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
$ver = [version]((Get-Item $sw).VersionInfo.FileVersion -replace '\s.*$', '')
$fixed = $false
if ($ver) {
  if (($ver.Major -eq 4 -and $ver.Minor -eq 7 -and $ver.Build -ge 4152) -or
      ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -lt 9000 -and $ver.Build -ge 4813) -or
      ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -ge 9366 -and $ver.Build -lt 10000) -or
      ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -ge 10011)) { $fixed = $true }
}
$pendingReboot = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
if (-not (Test-Path $sw)) { Info 'PATCH: .NET 4 System.Web.dll not found (no ASP.NET 4 on this host)' }
elseif ($OsBuild -lt 10240 -and -not $fixed) { Alert "PATCH: $($os.Caption) build $OsBuild - Microsoft lists NO fix for CVE-2026-142748 on Server 2012/2012 R2 (System.Web.dll $ver). Keep request-filtering deny rules, restrict outbound, and plan to migrate or isolate this server" }
elseif (-not $fixed) { Alert "PATCH: System.Web.dll $ver is NOT the fixed build - server is still exploitable by CVE-2026-142748" }
elseif ($pendingReboot) { Alert "PATCH: System.Web.dll $ver is fixed on disk but a Windows REBOOT is pending - if the .NET update was just installed the fix is not active until reboot" }
else { Info "PATCH: System.Web.dll $ver fixed, no reboot pending" }
$appcmd = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
if (Test-Path $appcmd) {
  $rf = (& $appcmd list config -section:system.webServer/security/requestFiltering) -join "`n"
  $miss = @('aspnet_webadmin', 'WinSxS', '(X(A))' | Where-Object { $rf -notmatch [regex]::Escape("sequence=`"$_`"") })
  if ($miss.Count) { Info "REQUEST FILTERING: deny rules missing for: $($miss -join ', ')" } else { Info 'REQUEST FILTERING: NemesIIS deny rules present' }
}

# ------------------------------------------------------------------ 2. Temporary ASP.NET Files
$tmpRoots = @(Get-ChildItem 'C:\Windows\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files' -Directory)
foreach ($tr in $tmpRoots) {
  $new = @(Get-ChildItem $tr.FullName -Recurse -File -Include 'App_Web_*', '*.compiled' | Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since })
  foreach ($f in $new) {
    $n = $f.Name
    if ($n -match '(?i)^(App_Web_)?default\.aspx\.') { Alert ("PAYLOAD: NemesIIS compile {0} created {1:yyyy-MM-dd HH:mm:ss}" -f $f.FullName, $f.CreationTime) }
    elseif ($f.FullName -match '(?i)\\root\\' -and $n -match '(?i)^(App_Web_)?[0-9a-z_]{6,}\.(aspx|ashx|asmx)\.') { Alert ("WEBSHELL?: compiled page {0} created {1:yyyy-MM-dd HH:mm:ss}" -f $f.FullName, $f.CreationTime) }
  }
}

# ------------------------------------------------------------------ 3. web roots
$roots = New-Object System.Collections.Generic.List[string]
if (Test-Path $appcmd) {
  foreach ($l in (& $appcmd list vdir /text:physicalPath)) { $p = [Environment]::ExpandEnvironmentVariables($l.Trim()); if ($p -and (Test-Path $p) -and -not $roots.Contains($p)) { $roots.Add($p) } }
}
if (-not $roots.Count -and (Test-Path 'C:\inetpub\wwwroot')) { $roots.Add('C:\inetpub\wwwroot') }
foreach ($r in $roots) {
  $chg = @(Get-ChildItem $r -Recurse -File -Include *.aspx, *.ashx, *.asmx, *.asp, *.asa, *.cer, *.config, *.dll, *.exe, *.ps1, *.bat |
    Where-Object { ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since) -and $_.FullName -notmatch '(?i)\\(logs|temp|cache|arcgiscache|arcgisoutput)\\' } | Select-Object -First 50)
  foreach ($f in $chg) {
    $lvl = if ($f.Extension -match '(?i)\.(aspx|ashx|asmx|asp|asa|cer)$') { 'ALERT' } else { 'INFO' }
    $m = "WEBROOT: {0} {1} (created {2:yyyy-MM-dd HH:mm} modified {3:yyyy-MM-dd HH:mm}, {4} B)" -f $lvl, $f.FullName, $f.CreationTime, $f.LastWriteTime, $f.Length
    if ($lvl -eq 'ALERT') { Alert $m } else { Info $m }
  }
}

# ------------------------------------------------------------------ 4. IIS logs since last run
$nem = '(?i)aspnet_webadmin|Shared\+Sub\+New|\(X\(A\)\)|NEMESIIS|nemesiis'
$logDirs = @()
if (Test-Path $appcmd) { $ld = (& $appcmd list config -section:system.applicationHost/sites /text:siteDefaults.logFile.directory) | Select-Object -First 1; if ($ld) { $logDirs += [Environment]::ExpandEnvironmentVariables($ld) } }
$logDirs += 'C:\inetpub\logs\LogFiles'
$logFiles = @($logDirs | Select-Object -Unique | ForEach-Object { Get-ChildItem $_ -Recurse -Filter 'u_ex*.log' } | Where-Object { $_.LastWriteTime -ge $Since })
$sinceUtc = $Since.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
$hits = New-Object System.Collections.Generic.List[object]
foreach ($lf in $logFiles) {
  $fields = $null
  foreach ($line in [IO.File]::ReadLines($lf.FullName)) {
    if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim().Split(' '); continue }
    if ($line.StartsWith('#') -or -not $fields -or $line -notmatch $nem) { continue }
    $p = $line.Split(' ')
    if ($p.Count -lt $fields.Count) { continue }
    if (("{0} {1}" -f $p[0], $p[1]) -lt $sinceUtc) { continue }
    $nr = $fields.Count - [array]::IndexOf($fields, 'cs-uri-stem') - 1
    $right = $p[($p.Count - $nr)..($p.Count - 1)]
    $rf2 = $fields[($fields.Count - $nr)..($fields.Count - 1)]
    $h = @{}; for ($i = 0; $i -lt $nr; $i++) { $h[$rf2[$i]] = $right[$i] }
    $hits.Add([pscustomobject]@{ T = "$($p[0]) $($p[1])"; Ip = $h['c-ip']; St = $h['sc-status']; Tt = $h['time-taken'] })
  }
}
if ($hits.Count) {
  $ok = @($hits | Where-Object { $_.St -in @('200', '500') })
  $byIp = ($hits | Group-Object Ip | ForEach-Object { "{0}({1})" -f $_.Name, (($_.Group | Group-Object St | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join '/') }) -join ' '
  if ($ok.Count) { Alert ("IIS: {0} NemesIIS requests answered 200/500 since {1} UTC - code may have run. First {2} UTC. IPs: {3}" -f $ok.Count, $sinceUtc, ($ok | Sort-Object T | Select-Object -First 1).T, $byIp) }
  else { Info ("IIS: {0} NemesIIS attempts, none answered 200/500 (blocked/patched). IPs: {1}" -f $hits.Count, $byIp) }
} else { Info "IIS: no NemesIIS lines since $sinceUtc UTC in $($logFiles.Count) log file(s)" }

# ------------------------------------------------------------------ 5. known artefacts
$art = @('C:\ProgramData\winsvc.exe', 'C:\ProgramData\b', 'C:\ProgramData\d.bat', 'C:\Windows\Temp\inst.bat', 'C:\Windows\Temp\o', 'C:\Windows\Temp\e',
  'C:\Windows\Temp\nn.txt', 'C:\temp\o', 'C:\temp\e', 'C:\temp\nn.txt', 'C:\Windows\System32\drivers\cosdjzzt.sys')
foreach ($a in $art) {
  if (Test-Path $a) {
    $i = Get-Item $a -Force
    $m = "ARTEFACT: {0} exists (modified {1:yyyy-MM-dd HH:mm})" -f $a, $i.LastWriteTime
    if ($i.LastWriteTime -ge $Since) { Alert "$m - CHANGED since last run" } else { Info $m }
  }
}
foreach ($d in @(Get-ChildItem 'C:\Windows\Temp' -Directory | Where-Object { $_.Name -match '^W\d{6,}$' })) { Alert ("ARTEFACT: avkiller stage folder {0} (created {1:yyyy-MM-dd HH:mm})" -f $d.FullName, $d.CreationTime) }
foreach ($f in @(Get-ChildItem 'C:\Windows\Temp' -File -Filter 'o_*.txt' | Where-Object { $_.Name -match '^o_\w{6}\.txt$' })) { Alert "ARTEFACT: NemesIIS output file $($f.FullName)" }
foreach ($n in 'WinComponent', 'WinUpdate', 'WinWatchdog') { if (schtasks.exe /Query /TN $n 2>$null) { Alert "PERSISTENCE: scheduled task $n exists" } }
foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
  $v = (Get-ItemProperty $k).WinComponent; if ($v) { Alert "PERSISTENCE: Run value WinComponent = $v in $k" }
}
if (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk") { Alert 'PERSISTENCE: Startup WinComponent.lnk exists' }

# ------------------------------------------------------------------ 6. w3wp children
$procs = @(Get-CimInstance Win32_Process)
$w3 = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' })
$w3ids = @($w3 | ForEach-Object { $_.ProcessId })
$bad = '(?i)^(cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|whoami|net|net1|curl|wget|schtasks|reg|sc|systeminfo|tasklist|netstat|ipconfig|nltest|winsvc|wx|zoom)\.exe$'
foreach ($c in @($procs | Where-Object { $w3ids -contains $_.ParentProcessId -and $_.Name -match $bad })) {
  $pool = ($w3 | Where-Object { $_.ProcessId -eq $c.ParentProcessId } | ForEach-Object { if ($_.CommandLine -match '-ap "([^"]+)"') { $Matches[1] } }) | Select-Object -First 1
  Alert ("PROCESS: w3wp ({0}) child {1} PID {2}: {3}" -f $pool, $c.Name, $c.ProcessId, ($c.CommandLine -replace '\s+', ' '))
}
foreach ($c in @($procs | Where-Object { $_.ExecutablePath -match '(?i)\\ProgramData\\[^\\]+\.exe$|\\Windows\\Temp\\|\\Users\\Public\\' })) { Alert ("PROCESS: running from drop folder {0} PID {1}" -f $c.ExecutablePath, $c.ProcessId) }

# ------------------------------------------------------------------ 7. network
$tcp = @(Get-NetTCPConnection -State Established, SynSent)
foreach ($t in $tcp) {
  $ra = $t.RemoteAddress
  if ($Block -contains $ra) { $pn = ($procs | Where-Object { $_.ProcessId -eq $t.OwningProcess }).Name; Alert ("NETWORK: connection to BLOCKLIST IP {0}:{1} by {2} (PID {3}, local port {4})" -f $ra, $t.RemotePort, $pn, $t.OwningProcess, $t.LocalPort); continue }
  $pr = $procs | Where-Object { $_.ProcessId -eq $t.OwningProcess } | Select-Object -First 1
  if ($pr -and $pr.Name -match '(?i)^(w3wp|powershell|pwsh|cmd|mshta|rundll32|regsvr32|wscript|cscript|winsvc|wx)\.exe$' -and (Test-PublicIp $ra) -and $t.LocalPort -notin @(80, 443)) {
    Info ("NETWORK: {0} PID {1} outbound to {2}:{3} (check it is an expected backend)" -f $pr.Name, $pr.ProcessId, $ra, $t.RemotePort)
  }
}

# ------------------------------------------------------------------ 8. services, tasks, security tools
foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since })) {
  $x = [xml]$ev.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
  $m = "SERVICE: installed {0:yyyy-MM-dd HH:mm} {1} -> {2}" -f $ev.TimeCreated, $dd.ServiceName, $dd.ImagePath
  $img = [string]$dd.ImagePath
  $susp = ($img -match '(?i)\\(Temp|Tmp|Users|PerfLogs|Public|\$Recycle\.Bin|inetpub)\\|\\ProgramData\\(?!Microsoft\\Windows Defender\\)[^\\]+\\?[^\\]*\.(exe|dll|sys|bat|cmd|ps1)|powershell|cmd(\.exe)? /c|mshta|rundll32') -or
          ($img -match '(?i)\\drivers\\([a-z]{6,10})\.sys' -and $Matches[1] -cmatch '^[a-z]+$' -and $img -notmatch '(?i)CrowdStrike|TrendAI|Trend Micro|\\wd\\|MpKsl'  -and $dd.ServiceName -cmatch '^[a-z]{6,10}$')
  if ($susp) { Alert "$m  <- suspicious location or random-looking driver name" } else { Info $m }
}
foreach ($tk in @(Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' -and $_.Date })) {
  $dt = [datetime]::MinValue
  if ([datetime]::TryParse($tk.Date, [ref]$dt) -and $dt -ge $Since) { Alert ("TASK: new/changed {0}{1} ({2:yyyy-MM-dd HH:mm}) -> {3} {4}" -f $tk.TaskPath, $tk.TaskName, $dt, ($tk.Actions | Select-Object -First 1).Execute, ($tk.Actions | Select-Object -First 1).Arguments) }
}
foreach ($svc in 'CSFalconService', 'ds_agent', 'TMBMServer', 'WinDefend') {
  $s = Get-Service $svc
  if ($s) { if ($s.Status -ne 'Running' -and $svc -ne 'WinDefend') { Alert "EDR: $svc is $($s.Status)" } else { Info "EDR: $svc $($s.Status)" } }
}

# ------------------------------------------------------------------ report
$hdr = "{0:yyyy-MM-dd HH:mm:ss} {1} [{5} build {6}, PS {7}] {8} | window since {2:yyyy-MM-dd HH:mm:ss} local | ALERT={3} INFO={4}" -f $Now, $env:COMPUTERNAME, $Since, $Alerts.Count, $Infos.Count, $os.Caption, $OsBuild, $PSVersionTable.PSVersion, $Mode
$body = @($hdr) + @($Alerts | ForEach-Object { "  [ALERT] $_" }) + @($Infos | ForEach-Object { "  [info]  $_" })
Add-Content -Path $LogFile -Value ($body + '') -Encoding UTF8
$body | ForEach-Object { if ($_ -match '\[ALERT\]') { Write-Host $_ -ForegroundColor Red } elseif ($_ -match '\[info\]') { Write-Host $_ -ForegroundColor Gray } else { Write-Host $_ -ForegroundColor Cyan } }
if (-not $Scan) { $Now.ToString('o') | Set-Content -Path $StateFile -Encoding ASCII }
# one CSV row per run, so a central share collects a fleet overview (summary.csv)
$sumFile = Join-Path $OutDir 'summary.csv'
$row = [pscustomobject]@{ Time = $Now.ToString('yyyy-MM-dd HH:mm:ss'); Host = $env:COMPUTERNAME; OS = $os.Caption; Build = $OsBuild; PS = "$($PSVersionTable.PSVersion)"; Mode = $Mode
  Since = $Since.ToString('yyyy-MM-dd HH:mm'); SystemWeb = "$ver"; Fixed = $fixed; Alerts = $Alerts.Count; FirstAlert = $(if ($Alerts.Count) { $Alerts[0] } else { '' }) }
if (Test-Path $sumFile) { $row | Export-Csv -Path $sumFile -NoTypeInformation -Encoding UTF8 -Append } else { $row | Export-Csv -Path $sumFile -NoTypeInformation -Encoding UTF8 }
if ($Alerts.Count) {
  $af = Join-Path $OutDir ("ALERT_{0}_{1:yyyyMMdd_HHmmss}.txt" -f $env:COMPUTERNAME, $Now)
  $body | Set-Content -Path $af -Encoding UTF8
  $msg = ($hdr + "`n" + (($Alerts | Select-Object -First 15) -join "`n")); if ($msg.Length -gt 30000) { $msg = $msg.Substring(0, 30000) }
  if (-not $NoEvent) { eventcreate.exe /T WARNING /ID 901 /L APPLICATION /SO IRWatch /D $msg | Out-Null }
  exit 2
}
if (-not $NoEvent) { eventcreate.exe /T INFORMATION /ID 900 /L APPLICATION /SO IRWatch /D $hdr | Out-Null }
exit 0
