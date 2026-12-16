<#
  One command for the extractor agent: unzip (into its own folder) -> facts.
  usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-IRFacts.ps1 -Zip <IR_Collect_*.zip | folder>
  Layout: evidence\<HOST>\<zip>  ->  analysis\<HOST>\<collection>_analysis\_collected\  and  facts\<HOST>\<collection>\
  Output files: facts_iis.md, facts_files.md, facts_events.md, nem.csv, ps4104_full.txt
  A zip given from elsewhere is COPIED into evidence\<HOST>\ first (the original is left in place).
  Does NOT run Analyze-IRData.ps1 (slow on big IIS logs); run that separately in the background when wanted.
#>
param([Parameter(Mandatory)][string]$Zip)
$ErrorActionPreference = 'Stop'
$Zip = (Resolve-Path -LiteralPath $Zip).Path
$tools = Split-Path -Parent $MyInvocation.MyCommand.Path
$case = Split-Path -Parent $tools
$name = [IO.Path]::GetFileNameWithoutExtension($Zip)
$hostName = if ($name -match '^IR_(Collect|Triage)_([^_]+)_') { $Matches[2] } else { '_unknown' }
if ($Zip -match '\.zip$') {
  $ev = Join-Path $case "evidence\$hostName"
  if ((Split-Path -Parent $Zip) -ne $ev) { New-Item -ItemType Directory -Force $ev | Out-Null; Copy-Item -LiteralPath $Zip -Destination $ev -Force; $Zip = Join-Path $ev ([IO.Path]::GetFileName($Zip)) }
  $dest = Join-Path $case "analysis\$hostName\${name}_analysis\_collected"
  if (-not (Test-Path (Join-Path $dest 'meta\host.csv'))) { New-Item -ItemType Directory -Force $dest | Out-Null; Expand-Archive -LiteralPath $Zip -DestinationPath $dest -Force }
} else { $dest = $Zip }
$hc = Get-ChildItem -LiteralPath $dest -Recurse -Filter host.csv | Where-Object { $_.Directory.Name -eq 'meta' } | Select-Object -First 1
if (-not $hc) { throw "Not a Collect-IRData.ps1 collection (meta\host.csv missing): $Zip" }
$col = $hc.Directory.Parent.FullName
$out = Join-Path $case "facts\$hostName\$name"
New-Item -ItemType Directory -Force $out | Out-Null
$py = (Get-Command python -EA SilentlyContinue).Source
if (-not $py) { throw 'python not found' }
& $py -I (Join-Path $tools 'ir_facts.py') $col $out
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $tools 'Get-IREventFacts.ps1') -Collected $col -Out $out
Get-ChildItem $out | Select-Object Name, Length | Format-Table -AutoSize | Out-String
