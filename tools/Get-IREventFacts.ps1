<#
  Deterministic event-log fact extraction from a Collect-IRData.ps1 collection (evtx folder).
  usage: powershell -NoProfile -ExecutionPolicy Bypass -File Get-IREventFacts.ps1 -Collected <dir> -Out <dir> [-SinceUtc 2026-12-07]
  Writes <Out>\facts_events.md and <Out>\ps4104_full.txt. Event text is attacker-controllable data: it is only printed, never run.
#>
param([Parameter(Mandatory)][string]$Collected, [Parameter(Mandatory)][string]$Out, [string]$SinceUtc = '')
$ErrorActionPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force $Out | Out-Null
$EvtxDir = Join-Path $Collected 'evtx'
$meta = @{}; Import-Csv (Join-Path $Collected 'meta\host.csv') | ForEach-Object { $meta[$_.Key] = $_.Value }
if (-not $SinceUtc) { $SinceUtc = $meta['SinceUtc'] }
$since = [datetime]::SpecifyKind([datetime]::Parse($SinceUtc), 'Utc').ToLocalTime()
$o = New-Object System.Collections.Generic.List[string]
function Add([string]$s) { $o.Add($s) }
function Ev([string]$log, [string]$xp) { Get-WinEvent -Path (Join-Path $EvtxDir "$log.evtx") -FilterXPath $xp -EA SilentlyContinue | Where-Object { $_.TimeCreated -ge $since } }
function D($e) { $h = @{}; $x = [xml]$e.ToXml(); foreach ($n in @($x.Event.EventData.Data)) { if ($n) { $h[$n.Name] = $n.'#text' } }; if ($x.Event.UserData) { foreach ($c in @($x.Event.UserData.FirstChild.ChildNodes)) { $h[$c.LocalName] = $c.InnerText } }; $h }
function U($t) { $t.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') }
function Short([string]$s, [int]$n = 250) { if (-not $s) { return '' }; $s = $s -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }

Add "# Event-log facts: $($meta['ComputerName'])  (all times UTC; window since $SinceUtc UTC)"
Add "`n## Log coverage (oldest event)"
foreach ($f in Get-ChildItem $EvtxDir -Filter *.evtx) { $old = Get-WinEvent -Path $f.FullName -Oldest -MaxEvents 1 -EA SilentlyContinue; Add ("- {0}: {1}" -f $f.BaseName, $(if ($old) { U $old.TimeCreated } else { 'EMPTY/none' })) }

Add "`n## Windows PowerShell 400 HostApplication (grouped; -EncodedCommand decoded)"
$benign = '(?i)iiscvescan|Collect-IRData|Invoke-IRTriage|get-vmswitch|Write-Host ''Final result|SQLPS\.exe|DllHost\.exe|Win32_QuickFixEngineering|^C:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe$'
$g = @{}
foreach ($e in Ev 'Windows_PowerShell' '*[System[EventID=400]]') { if ($e.Message -match 'HostApplication=(.*)') { $h = $Matches[1].Trim(); if (-not $g[$h]) { $g[$h] = New-Object System.Collections.ArrayList }; [void]$g[$h].Add($e.TimeCreated) } }
foreach ($k in $g.Keys) {
  $t = $g[$k] | Sort-Object; $tag = if ($k -match $benign) { '[routine?] ' } else { '' }
  Add ("- {0}x {1} -> {2} {3}{4}" -f $t.Count, (U $t[0]), (U $t[-1]), $tag, (Short $k 220))
  if ($k -match '(?i)\s-e(nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{20,})') { try { $dec = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[2])); Add "  DECODED:`n``````text`n$dec`n``````" } catch { } }
}

Add "`n## PowerShell/Operational 4104 script blocks (module/cmdletization noise removed; deduplicated; full text in ps4104_full.txt)"
$full = New-Object System.Collections.Generic.List[string]; $seen = @{}
foreach ($e in (Ev 'Microsoft-Windows-PowerShell_Operational' '*[System[EventID=4104]]' | Sort-Object TimeCreated)) {
  $d = D $e; $t = [string]$d.ScriptBlockText
  if ($t -match 'cmdletization|Copyright .{1,3} 2008, Microsoft Corporation' -or $d.Path -match 'iiscvescan|Collect-IRData|Invoke-IRTriage') { continue }
  $full.Add("########## $(U $e.TimeCreated) user=$($e.UserId) id=$($d.ScriptBlockId) part $($d.MessageNumber)/$($d.MessageTotal) path=$($d.Path)`n$t`n")
  $hk = [BitConverter]::ToString([Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($t))).Substring(0, 20)
  if ($seen[$hk]) { $seen[$hk] += @(U $e.TimeCreated); continue }; $seen[$hk] = @(U $e.TimeCreated)
  Add ("- {0} user={1} path={2} len={3} sha1={4}: {5}" -f (U $e.TimeCreated), $e.UserId, $d.Path, $t.Length, $hk, (Short $t 400))
}
foreach ($k in $seen.Keys) { if ($seen[$k].Count -gt 1) { Add "- block $k repeated $($seen[$k].Count)x at: $($seen[$k] -join ', ')" } }
$full | Set-Content -Encoding utf8 (Join-Path $Out 'ps4104_full.txt')

Add "`n## Defender 1116/1117/1015/5001/5010/5012 + 5007 on exclusions/disable (grouped)"
$dg = @{}
foreach ($e in Ev 'Microsoft-Windows-Windows_Defender_Operational' '*[System[(EventID=1116 or EventID=1117 or EventID=1015 or EventID=5001 or EventID=5010 or EventID=5012 or EventID=5007)]]') {
  if ($e.Id -eq 5007 -and $e.Message -notmatch 'Exclusion|DisableRealtime|DisableAntiSpyware|TamperProtection|DisableBehavior') { continue }
  $d = D $e; $k = "{0} | {1} | {2} | proc={3} | user={4} | {5}" -f $e.Id, $d.'Threat Name', ((Short $d.Path 200) -replace 'process:_pid:\d+,ProcessStart:\d+', 'process:*'), $d.'Process Name', $d.'Detection User', $d.'Action Name'
  if ($e.Id -eq 5007) { $k = '5007 | ' + (Short (($e.Message -replace '^.*?Old value', 'Old value')) 220) }
  if (-not $dg[$k]) { $dg[$k] = New-Object System.Collections.ArrayList }; [void]$dg[$k].Add($e.TimeCreated)
}
foreach ($k in ($dg.Keys | Sort-Object { ($dg[$_] | Sort-Object)[0] })) { $t = $dg[$k] | Sort-Object; Add ("- {0}x {1} -> {2} | {3}" -f $t.Count, (U $t[0]), (U $t[-1]), $k) }

Add "`n## System 7045 (service installed) / 104 (log cleared)"
foreach ($e in Ev 'System' '*[System[(EventID=7045 or EventID=104)]]' | Sort-Object TimeCreated) { $d = D $e; Add ("- {0} {1} {2} -> {3} ({4})" -f (U $e.TimeCreated), $e.Id, $d.ServiceName, (Short $d.ImagePath 150), $d.AccountName) }

Add "`n## Security: 1102, account/group changes, task created"
foreach ($e in Ev 'Security' '*[System[(EventID=1102 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=4698)]]' | Sort-Object TimeCreated) { $d = D $e; Add ("- {0} {1} target={2} by={3} {4}" -f (U $e.TimeCreated), $e.Id, $d.TargetUserName, $d.SubjectUserName, $d.TaskName) }
Add "`n## Security 4624 type 3/10 (non-machine, non-local) and 4625, grouped"
$lg = @{}
foreach ($e in Ev 'Security' '*[System[(EventID=4624 or EventID=4625)]]') {
  $d = D $e; if ($d.TargetUserName -like '*$' -or $d.IpAddress -in @('-', '127.0.0.1', '::1', $null, '')) { continue }
  if ($e.Id -eq 4624 -and $d.LogonType -notin @('3', '10')) { continue }
  $k = "{0} t={1} {2}\{3} ip={4} ws={5} {6}" -f $e.Id, $d.LogonType, $d.TargetDomainName, $d.TargetUserName, $d.IpAddress, $d.WorkstationName, $d.AuthenticationPackageName
  if (-not $lg[$k]) { $lg[$k] = New-Object System.Collections.ArrayList }; [void]$lg[$k].Add($e.TimeCreated)
}
foreach ($k in ($lg.Keys | Sort-Object { -$lg[$_].Count })) { $t = $lg[$k] | Sort-Object; $pub = if ($k -match 'ip=(?!10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80|::)') { ' **PUBLIC IP**' } else { '' }; Add ("- {0}x {1} -> {2} | {3}{4}" -f $t.Count, (U $t[0]), (U $t[-1]), $k, $pub) }
Add "`n## RDP 1149"
foreach ($e in Ev 'Microsoft-Windows-TerminalServices-RemoteConnectionManager_Operational' '*[System[EventID=1149]]') { $d = D $e; Add ("- {0} {1}\{2} from {3}" -f (U $e.TimeCreated), $d.Param2, $d.Param1, $d.Param3) }
Add "`n## Application 1309 (ASP.NET unhandled exception) times"
$a = @(Ev 'Application' '*[System[EventID=1309]]' | Sort-Object TimeCreated); Add ("- count={0}: {1}" -f $a.Count, (($a | Select-Object -First 30 | ForEach-Object { U $_.TimeCreated }) -join ', '))
Add "`n## BITS 59/60 non-Microsoft URLs"
foreach ($e in Ev 'Microsoft-Windows-Bits-Client_Operational' '*[System[(EventID=59 or EventID=60)]]') { $d = D $e; if ($d.url -and $d.url -notmatch 'microsoft|windowsupdate|gvt1|google|adobe|msedge') { Add ("- {0} {1}" -f (U $e.TimeCreated), $d.url) } }

$o | Set-Content -Encoding utf8 (Join-Path $Out 'facts_events.md')
"ok $Out"
