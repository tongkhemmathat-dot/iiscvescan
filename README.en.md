# iiscvescan – Windows / IIS compromise triage

English | [ภาษาไทย](README.md)

Read-only PowerShell triage for Windows hosts suspected of compromise, with focus on IIS web servers and the
December 2026 IIS vulnerabilities:

- **NemesIIS – CVE-2026-142748** (.NET Framework / ASP.NET pre-auth RCE, exploited in the wild)
- **iis2bleed – CVE-2026-145705** (HTTP.sys memory disclosure over HTTP/2 / HTTP/3)

It answers two questions:

1. **Were files dropped or persistence planted?** Webshells, compiled exploit payloads in `Temporary ASP.NET Files`,
   new executables/scripts in drop folders, scheduled tasks, services, Run keys, WMI, IIS native modules, accounts,
   Defender exclusions, known NemesIIS campaign artefacts.
2. **Are there signs of data theft or credential exposure?** Staged archives/DB backups/dumps, exfil and
   remote-access tools, outbound connections, BITS transfers, credential dumping, SQL Server backups/config changes,
   explicit machineKeys, passwords in account descriptions.

It also checks the **patch / exposure status** for both CVEs, scans IIS logs for generic web-attack patterns
(NemesIIS, command execution, Log4Shell, ProxyShell, Telerik, webshell names, SQLi, traversal) and the iis2bleed request
pattern, and **copies the raw IIS / HTTPERR logs** of the window for offline analysis.

The script changes nothing on the host. It only writes its output folder and a zip.

## Compatibility

Windows 7 / Server 2008 R2 through Windows 11 / Server 2025, Windows PowerShell 2.0–5.1 and PowerShell 7, any OS
language, with or without IIS / SQL Server. A 32-bit PowerShell relaunches itself as 64-bit.

## Download

**[⬇ Ready-to-run zip on the Releases page](https://github.com/tongkhemmathat-dot/iiscvescan/releases/latest)**. Extract it and run; nothing to install.

```
iiscvescan/
├─ Invoke-IRTriage.ps1        main script
├─ run_triage.cmd             launcher: last 3 days
├─ run_triage_nemesiis.cmd    launcher: from 2026-12-07 00:00 UTC
├─ ioc.txt                    public NemesIIS IOCs (edit / delete as needed)
├─ README.txt                 detailed guide (Thai)
├─ README.md / README.en.md   short guide (Thai / English)
└─ AI_ANALYSIS_GUIDE.md       guide for AI-assisted analysis
```

Verify the download against the SHA-256 shown on the release page, and unblock it if Windows SmartScreen
complains about the `.cmd` files:

```powershell
Get-FileHash .\iiscvescan-v*.zip -Algorithm SHA256
Unblock-File .\iiscvescan-v*.zip
```

## Quick start

1. Extract the zip, or copy `Invoke-IRTriage.ps1`, `run_triage.cmd`, `run_triage_nemesiis.cmd` and (optional) `ioc.txt` into one folder on the host.
2. Right-click a launcher → **Run as administrator**:
   - `run_triage.cmd`: last 3 days
   - `run_triage_nemesiis.cmd`: from 2026-12-07 00:00 UTC (covers the first NemesIIS / iis2bleed exploitation)
3. Collect `C:\IR_Triage_<HOST>_<yyyyMMdd_HHmmss>.zip`.

Or run it directly from an elevated prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -DebugLog
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -Days 7 -AllDrives
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -SinceUtc "2026-12-07 00:00" -IisLogDays 5
```

## Main options

| Option | Default | Meaning |
|---|---|---|
| `-Days N` | 3 | Window = last N days (ignored when `-SinceUtc` is given) |
| `-SinceUtc "yyyy-MM-dd HH:mm"` | – | Window start in UTC |
| `-IisLogDays N` | window | Days of raw IIS/HTTPERR logs to copy (`0` = none) |
| `-MaxIisLogMB N` | 2048 | Size cap for copied logs (newest first) |
| `-IisLogDir <dir>` | – | Extra IIS log folders |
| `-IocFile <file>` | `ioc.txt` beside the script | IOC list: IPv4 = IP IOC, 64-hex = SHA-256, other = string/file name, `#` = comment |
| `-IocIp`, `-IocString` | – | Extra IOCs (comma-separated) |
| `-AllDrives` | off | Scan every fixed drive for new/changed files (slow) |
| `-OutDir <dir>` | `C:\IR_Triage_<host>_<time>` | Output folder |
| `-DebugLog` | off (on in launchers) | Write `debug.log` (timings, counts, skip/flag decisions) |

## Output

Start with `summary.txt` / `FINDINGS.csv` (HIGH / MEDIUM). Other files: `hostinfo.txt` (incl. vulnerability status),
`iis_exploit_lines.csv`, `iis_logs\` + `iis_logs_manifest.csv`, `temp_aspnet_files.csv`, `webroot_scripts.csv`,
`files_new_or_modified.csv`, persistence CSVs, `processes.csv`, `tcp_connections.csv`, `eventlog_timeline.csv`, `evtx\`,
`debug.log`, `errors.log`, `timings.csv`. See [README.txt](README.txt) (Thai) and
[AI_ANALYSIS_GUIDE.md](AI_ANALYSIS_GUIDE.md) for the full description.

To have an AI assistant analyse a result, give it `AI_ANALYSIS_GUIDE.md` together with the output zip.

## IOCs

`ioc.txt` ships with public NemesIIS IOCs (Huntress, Field Effect, Recon InfoSec, ThreatDefence; Dec 2026) and IPs
observed in an investigated intrusion. Most are rented hosting that rotates quickly: treat hits as leads.
Edit or delete the file for other cases. The generic detection rules work without it.

## Cautions

- Run as Administrator, or Security log, Prefetch, BAM and other users' data will be missing.
- EDR/AV may flag the script because it contains detection strings (e.g. `DownloadFile`, `mimikatz`). Tell your SOC first.
- No HIGH findings does **not** prove a host is clean. IIS logs omit POST bodies, and many hosts lack process auditing.
  Correlate with EDR telemetry and firewall/proxy logs.
- The output (including copied IIS logs) contains internal and user data. Handle it as confidential incident data.
- Collect memory/disk images first if you need them. Running the script updates some file access times.
- If `Compiled payload` is reported, preserve the files in `Temporary ASP.NET Files` before cleaning up.
- Patch tables in the script come from public December 2026 reporting. Confirm them against Microsoft's advisories.

## Changelog

| Version | Changes |
|---|---|
| v1.0.1 | Script prints its version (console, `hostinfo.txt`, `debug.log`). READMEs add download, SHA-256 check and Unblock-File notes. |
| v1.0.0 | First release: dropped files / persistence / data-theft checks, NemesIIS + iis2bleed patch status, IIS log rules, IIS log collection. |

## References

- Huntress – NemesIIS exploitation: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Field Effect – Mass exploitation of NemesIIS: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Recon InfoSec – NemesIIS in the wild: https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- ThreatDefence – NemesIIS patching and hunting: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- Searchlight Cyber – NemesIIS write-up: https://www.slcyber.io/research/nemesiis-writeup
- Kudelski Security – iis2bleed: https://kudelskisecurity.com/research/iis2bleed
