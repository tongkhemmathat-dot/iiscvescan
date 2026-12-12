# iiscvescan – Windows / IIS compromise triage

English | [ภาษาไทย](README.md)

Read-only PowerShell tooling for Windows hosts suspected of compromise, with focus on IIS web servers and the
December 2026 IIS vulnerabilities:

- **NemesIIS – CVE-2026-142748** (.NET Framework / ASP.NET pre-auth RCE, exploited in the wild)
- **iis2bleed – CVE-2026-145705** (HTTP.sys memory disclosure over HTTP/2 / HTTP/3)

It answers **(1) were files dropped or persistence planted?** and **(2) are there signs of data theft or credential
exposure?** It also checks the patch / exposure status of both CVEs and hunts IIS logs for attack patterns.

## Two ways to run

| Mode | When | Files |
|---|---|---|
| **A. Two-stage (recommended)** | Always, and especially when **endpoint protection blocks the script** (`ScriptContainedMaliciousContent`) | `Collect-IRData.ps1` on the host → `Analyze-IRData.ps1` on the analyst PC |
| B. Single step | The host allows the script to run | `Invoke-IRTriage.ps1` |

Detection scripts contain malware keywords (e.g. `mimikatz`, `DownloadString`), so AMSI-based protection often blocks
them. In mode A the on-host collector contains **no detection logic or keywords**: it only gathers raw data. All rules
run off-host. This also minimises the footprint on a compromised machine, and you can re-analyse with updated rules
without touching the host again.

> Neither mode changes anything on the host. Only the output folder and zip are written.

## Download

**[⬇ Releases](https://github.com/tongkhemmathat-dot/iiscvescan/releases/latest)** contain two zips:

| File | For | Contents |
|---|---|---|
| `iiscvescan-collector-v*.zip` | **the host** (small, no detection rules) | `Collect-IRData.ps1`, `run_collect.cmd`, `run_collect_nemesiis.cmd`, `README_COLLECT.txt` |
| `iiscvescan-v*.zip` | **the analyst PC** (everything) | analyzer, `ioc.txt`, `Invoke-IRTriage.ps1`, guides |

```powershell
Get-FileHash .\iiscvescan-*.zip -Algorithm SHA256   # compare with the release page
Unblock-File .\iiscvescan-*.zip                      # if SmartScreen complains
```

## Mode A

**Step 1 – on the host** (Administrator)
1. Extract `iiscvescan-collector-v*.zip`, e.g. to `C:\IR\`.
2. Right-click → **Run as administrator**: `run_collect.cmd` (last 3 days) or `run_collect_nemesiis.cmd` (from 2026-12-07 00:00 UTC).
3. Take `C:\IR_Collect_<HOST>_<time>.zip` off the host.

**Step 2 – on the analyst PC** (Windows, PowerShell 5.1+, no admin needed)
1. Extract `iiscvescan-v*.zip`.
2. **Drag the collection zip onto `run_analyze.cmd`**, or:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Analyze-IRData.ps1 -Path C:\cases\IR_Collect_HOST_20261210_120000.zip
   ```
3. Read `<zip name>_analysis\summary.txt` and `FINDINGS.csv`.

The analyzer contains detection signatures. Allow its folder on the analyst PC if local protection flags it.

## Mode B

Extract `iiscvescan-v*.zip` on the host and run `run_triage.cmd` or `run_triage_nemesiis.cmd` as administrator.
Results: `C:\IR_Triage_<HOST>_<time>.zip`. If you get `ScriptContainedMaliciousContent`, use mode A.

## Extra tools (`tools/`)

- **`Invoke-IRFacts.ps1`**: turns a collection into a compact fact sheet (decoded PowerShell, header-aware IIS parsing, attacked-path list). Includes example Claude Code agents (Haiku extractor, Sonnet analyst).
- **`Watch-NemesIIS.ps1`**: fleet scan or hourly watch for NemesIIS re-exploitation. Works on Windows Server 2012 R2 (PowerShell 4.0) and later.
- **`Dump-W3wp.ps1`**: w3wp memory dump without downtime (ProcDump `-r`).

See [tools/README.md](tools/README.md) (Thai).

## Main options

Collector / Invoke-IRTriage: `-Days N` (3), `-SinceUtc "yyyy-MM-dd HH:mm"`, `-IisLogDays N`, `-MaxIisLogMB N` (2048),
`-IisLogDir <dir>`, `-AllDrives`, `-OutDir <dir>`, collector only: `-NoWebContent` (list/hash web-root scripts but do not copy them).

Analyzer: `-Path <zip|folder>` (required), `-IocFile` (default `ioc.txt` beside the script; IPv4 = IP, 64-hex = SHA-256,
other = string/file name), `-IocIp`, `-IocString`, `-SinceUtc` (override window), `-OutDir`, `-DebugLog`.

## Output

Start with `summary.txt` / `FINDINGS.csv` (HIGH / MEDIUM). Also `hostinfo.txt` (host, patch status, event-log coverage),
`iis_exploit_lines.csv`, `temp_aspnet_files.csv`, `webroot_scripts.csv`, `files_new_or_modified.csv`, persistence CSVs,
`processes.csv`, `tcp_connections.csv`, `eventlog_timeline.csv`. See [README.txt](README.txt) (Thai) and
[AI_ANALYSIS_GUIDE.md](AI_ANALYSIS_GUIDE.md). For AI-assisted analysis, give the assistant `AI_ANALYSIS_GUIDE.md` with the results.

## Compatibility

- Collector / Invoke-IRTriage: Windows 7 / 2008 R2 → Windows 11 / Server 2025, PowerShell 2.0–5.1 and 7, any language. 32-bit PowerShell relaunches as 64-bit.
- Analyzer: Windows with PowerShell 5.1+ (uses `Get-WinEvent -Path` for .evtx files).

## IOCs

`ioc.txt` ships with public NemesIIS IOCs (Huntress, Field Effect, Recon InfoSec, ThreatDefence; Dec 2026) and IPs observed
in an investigated intrusion. Treat hits as leads. Edit it and re-run the analyzer: you do not need to collect again.

## Cautions

- Run the collector as Administrator.
- **Do not disable or bypass endpoint protection** on a possibly compromised host. Use mode A, or ask your SOC for a targeted (hash-based) allow rule.
- No HIGH finding does not prove a host is clean. IIS logs omit POST bodies, process auditing is often off, and the collector does not copy binaries (hash only). Correlate with EDR and firewall/proxy logs.
- Output contains internal data (web.config, logs, account names): keep it confidential and never commit it to this repository.
- Take memory/disk images first if you need them.
- **Patching does not undo key theft.** Rotate machineKey / AutoGenKeys and web.config secrets on any host that was exploited.
- Patch tables come from public December 2026 reporting. Confirm them against Microsoft's advisories.

## Changelog

| Version | Changes |
|---|---|
| v2.0.0 | Two-stage mode: `Collect-IRData.ps1` (no detection content, AMSI-friendly) + `Analyze-IRData.ps1` (offline). New launchers and a separate collector package. |
| v1.0.1 | Script prints its version. READMEs add download, SHA-256 and Unblock-File notes. |
| v1.0.0 | First release (`Invoke-IRTriage.ps1`, single step). |

## References

- Huntress – NemesIIS exploitation: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Field Effect – Mass exploitation of NemesIIS: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Recon InfoSec – NemesIIS in the wild: https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- ThreatDefence – NemesIIS patching and hunting: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- Searchlight Cyber – NemesIIS write-up: https://www.slcyber.io/research/nemesiis-writeup
- Kudelski Security – iis2bleed: https://kudelskisecurity.com/research/iis2bleed
