# iiscvescan – ตรวจสอบเครื่อง Windows / IIS ที่สงสัยว่าถูกเจาะ

[English](README.en.md) | ภาษาไทย

ชุดเครื่องมือ PowerShell แบบ**อ่านอย่างเดียว** สำหรับตรวจเครื่อง Windows ที่สงสัยว่าถูกโจมตี
เน้นเว็บเซิร์ฟเวอร์ IIS และช่องโหว่ IIS ที่ประกาศในเดือนธันวาคม 2026:

- **NemesIIS – CVE-2026-142748**: .NET Framework / ASP.NET รันโค้ดจากระยะไกลได้โดยไม่ต้องยืนยันตัวตน (มีการโจมตีจริงแล้ว)
- **iis2bleed – CVE-2026-145705**: HTTP.sys รั่วข้อมูลในหน่วยความจำผ่าน HTTP/2 / HTTP/3

ตอบ 2 คำถาม: **(1) มีการวางไฟล์ / ฝัง backdoor ไว้ไหม** และ **(2) มีร่องรอยการขโมยข้อมูลหรือรหัสผ่านรั่วไหม**
พร้อมตรวจสถานะ patch ของทั้ง 2 CVE และหารูปแบบการโจมตีใน IIS log

## มี 2 แบบให้เลือก

| แบบ | ใช้เมื่อ | ไฟล์ |
|---|---|---|
| **A. 2 ขั้นตอน (แนะนำ)** | ใช้ได้ทุกกรณี โดยเฉพาะเมื่อ **antivirus / EDR บล็อกสคริปต์** (ข้อความ `ScriptContainedMaliciousContent`) | `Collect-IRData.ps1` (รันบนเครื่องเป้าหมาย) → `Analyze-IRData.ps1` (รันบนเครื่องผู้วิเคราะห์) |
| B. ทำครบในขั้นตอนเดียว | เครื่องเป้าหมายอนุญาตให้รันสคริปต์ได้ | `Invoke-IRTriage.ps1` |

**ทำไมต้องแบบ A:** สคริปต์ที่มีกฎตรวจจับจะมีคำค้นของ malware อยู่ในตัว (เช่น `mimikatz`, `DownloadString`) antivirus จึงมักบล็อกสคริปต์แบบนี้
แบบ A จึงแยกเป็น 2 ส่วน ตัวเก็บข้อมูลที่รันบนเครื่องเป้าหมาย**ไม่มีกฎตรวจจับหรือคำค้นใดๆ** ทำหน้าที่เก็บข้อมูลดิบอย่างเดียว
ส่วนกฎตรวจจับทั้งหมดไปรันบนเครื่องของผู้วิเคราะห์ ข้อดีเพิ่มเติมคือเครื่องที่ถูกเจาะได้รับผลกระทบน้อยที่สุด
และปรับกฎแล้ววิเคราะห์ซ้ำได้โดยไม่ต้องกลับไปที่เครื่องเดิม

> ทั้ง 2 แบบไม่ลบ ไม่แก้ไข และไม่ติดตั้งอะไรบนเครื่อง สิ่งเดียวที่เขียนคือโฟลเดอร์ผลลัพธ์และไฟล์ zip

## ดาวน์โหลด

**[⬇ หน้า Releases](https://github.com/tongkhemmathat-dot/iiscvescan/releases/latest)** มี 2 ไฟล์

| ไฟล์ | สำหรับ | ภายใน |
|---|---|---|
| `iiscvescan-collector-v*.zip` | **เครื่องเป้าหมาย** (เล็ก ไม่มีกฎตรวจจับ) | `Collect-IRData.ps1`, `run_collect.cmd`, `run_collect_nemesiis.cmd`, `README_COLLECT.txt` |
| `iiscvescan-v*.zip` | **เครื่องผู้วิเคราะห์** (ครบทุกไฟล์) | ไฟล์ทั้งหมดใน repo: ตัววิเคราะห์, `ioc.txt`, `Invoke-IRTriage.ps1`, คู่มือ |

ตรวจไฟล์ที่ดาวน์โหลดโดยเทียบ SHA-256 กับค่าในหน้า Release และปลดบล็อกถ้า Windows ขึ้น SmartScreen

```powershell
Get-FileHash .\iiscvescan-*.zip -Algorithm SHA256
Unblock-File .\iiscvescan-*.zip
```

## วิธีใช้แบบ A (2 ขั้นตอน)

**ขั้นที่ 1 – บนเครื่องที่จะตรวจ** (ต้องเป็น Administrator)
1. แตกไฟล์ `iiscvescan-collector-v*.zip` ไปไว้บนเครื่อง เช่น `C:\IR\`
2. คลิกขวาแล้วเลือก **Run as administrator**
   - `run_collect.cmd`: เก็บข้อมูลย้อนหลัง 3 วัน
   - `run_collect_nemesiis.cmd`: เก็บตั้งแต่ 2026-12-07 00:00 UTC ให้ครอบคลุมการโจมตี NemesIIS / iis2bleed ครั้งแรก
3. นำไฟล์ `C:\IR_Collect_<ชื่อเครื่อง>_<วันเวลา>.zip` ออกมา

**ขั้นที่ 2 – บนเครื่องผู้วิเคราะห์** (Windows + PowerShell 5.1 ขึ้นไป ไม่ต้องเป็น Administrator)
1. แตกไฟล์ `iiscvescan-v*.zip`
2. **ลาก zip จากขั้นที่ 1 มาวางบน `run_analyze.cmd`** หรือสั่งเอง
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Analyze-IRData.ps1 -Path C:\cases\IR_Collect_HOST_20261210_120000.zip
   ```
3. เปิดผลที่ `<ชื่อ zip>_analysis\summary.txt` และ `FINDINGS.csv`

> ตัววิเคราะห์มีกฎตรวจจับอยู่ในตัว antivirus บนเครื่องผู้วิเคราะห์ก็อาจแจ้งเตือนได้เช่นกัน ให้อนุญาตเฉพาะโฟลเดอร์ของเครื่องมือบนเครื่องผู้วิเคราะห์

## วิธีใช้แบบ B (ขั้นตอนเดียว)

แตก `iiscvescan-v*.zip` บนเครื่องที่จะตรวจ แล้วคลิกขวาที่ `run_triage.cmd` หรือ `run_triage_nemesiis.cmd` แล้วเลือก **Run as administrator**
ผลจะอยู่ที่ `C:\IR_Triage_<ชื่อเครื่อง>_<วันเวลา>.zip` ถ้าขึ้นข้อความ `ScriptContainedMaliciousContent` ให้เปลี่ยนไปใช้แบบ A

## เครื่องมือเสริม (`tools/`)

- **`Invoke-IRFacts.ps1`**: แปลง collection เป็นสรุปข้อเท็จจริงขนาดเล็ก (ถอดรหัส PowerShell, parse IIS log แบบอ่าน header, รายการ path ที่ถูกโจมตี) และมีตัวอย่าง Claude Code agent แบบ Haiku/Sonnet
- **`Watch-NemesIIS.ps1`**: สแกนทุกเครื่องหรือเฝ้าระวังรายชั่วโมง ใช้ได้กับ Windows Server 2012 R2 ขึ้นไป
- **`Dump-W3wp.ps1`**: dump memory ของ w3wp โดยไม่ต้องหยุดระบบ (ProcDump `-r`)

รายละเอียดอยู่ใน [tools/README.md](tools/README.md)

## ตัวเลือกหลัก

**Collect-IRData.ps1** (และ Invoke-IRTriage.ps1)

| ตัวเลือก | ค่าเริ่มต้น | ความหมาย |
|---|---|---|
| `-Days N` | 3 | เก็บ / ตรวจย้อนหลัง N วัน (ไม่ใช้ถ้าระบุ `-SinceUtc`) |
| `-SinceUtc "yyyy-MM-dd HH:mm"` | – | เวลาเริ่มต้นแบบ UTC (เวลาไทย = UTC+7) |
| `-IisLogDays N` | เท่าช่วงที่ตรวจ | จำนวนวันของ IIS/HTTPERR log ที่คัดลอก (`0` = ไม่คัดลอก) |
| `-MaxIisLogMB N` | 2048 | ขนาดสูงสุดของ log ที่คัดลอก (เก็บไฟล์ใหม่สุดก่อน) |
| `-IisLogDir <โฟลเดอร์>` | – | โฟลเดอร์ IIS log เพิ่มเติม |
| `-AllDrives` | ปิด | ไล่ไฟล์ใหม่ในทุกไดรฟ์ (ช้า) |
| `-NoWebContent` | ปิด | (เฉพาะ collector) ไม่คัดลอกไฟล์สคริปต์/config จาก web root เก็บแค่รายชื่อและ hash |
| `-OutDir <โฟลเดอร์>` | `C:\IR_Collect_...` | ที่เก็บผลลัพธ์ |

**Analyze-IRData.ps1**

| ตัวเลือก | ความหมาย |
|---|---|
| `-Path <zip หรือโฟลเดอร์>` | ผลจาก collector (บังคับ) |
| `-IocFile <ไฟล์>` | รายการ IOC (ค่าเริ่มต้น `ioc.txt` ข้างสคริปต์): IPv4 = IP, 64 hex = SHA-256, ค่าอื่น = ข้อความ/ชื่อไฟล์ |
| `-IocIp`, `-IocString` | เพิ่ม IOC จากบรรทัดคำสั่ง |
| `-SinceUtc` | เปลี่ยนช่วงเวลาที่วิเคราะห์ (ค่าเริ่มต้น = ช่วงที่ collector เก็บ) |
| `-OutDir`, `-DebugLog` | ที่เก็บผลลัพธ์ / เขียน `analysis_debug.log` |

## การอ่านผล

เปิด **`summary.txt`** หรือ **`FINDINGS.csv`** ก่อน
- **HIGH** ต้องตรวจทันที เช่น webshell, payload ที่คอมไพล์ไว้, request โจมตีที่ได้ 2xx, ไฟล์ตรงกับ IOC, persistence ใหม่, การเชื่อมต่อไป C2, ยังไม่ได้ patch
- **MEDIUM** ควรตรวจว่าเป็นของปกติหรือไม่

ไฟล์สำคัญ: `hostinfo.txt` (ข้อมูลเครื่อง, สถานะ patch, event log ครอบคลุมช่วงเวลาหรือไม่), `iis_exploit_lines.csv`,
`temp_aspnet_files.csv`, `webroot_scripts.csv`, `files_new_or_modified.csv`, CSV ของ persistence, `processes.csv`,
`tcp_connections.csv`, `eventlog_timeline.csv` รายละเอียดอยู่ใน [README.txt](README.txt)

ถ้าต้องการให้ AI ช่วยวิเคราะห์ ให้แนบ [AI_ANALYSIS_GUIDE.md](AI_ANALYSIS_GUIDE.md) ไปพร้อมกับผลลัพธ์

## รองรับ

- **Collector / Invoke-IRTriage**: Windows 7 / Server 2008 R2 ถึง Windows 11 / Server 2025, PowerShell 2.0–5.1 และ 7, ทุกภาษา ถ้าเปิดด้วย PowerShell 32 บิต จะสลับไปใช้ 64 บิตให้เอง
- **Analyzer**: Windows + PowerShell 5.1 ขึ้นไป (ใช้ `Get-WinEvent` อ่านไฟล์ .evtx)

## IOC

`ioc.txt` มี IOC สาธารณะของ NemesIIS จาก Huntress, Field Effect, Recon InfoSec และ ThreatDefence (ธ.ค. 2026)
และ IP ที่พบจากการสอบสวนเหตุการณ์จริง ส่วนใหญ่เป็น hosting เช่าที่เปลี่ยนบ่อย **ให้ใช้เป็นเบาะแส ไม่ใช่ข้อพิสูจน์**
แก้ไขได้ตามกรณี และวิเคราะห์ซ้ำได้โดยไม่ต้องเก็บข้อมูลใหม่

## ข้อควรระวัง

- รัน collector แบบ **Administrator** ไม่อย่างนั้นจะไม่ได้ Security log, Prefetch, BAM และข้อมูลของผู้ใช้อื่น
- **อย่าปิดหรือหลบ antivirus** บนเครื่องที่สงสัยว่าถูกเจาะ ถ้าถูกบล็อกให้ใช้แบบ A หรือขอ SOC อนุญาตแบบเจาะจง (ใช้ SHA-256 ของไฟล์)
- ถ้าไม่พบ HIGH **ไม่ได้แปลว่าเครื่องปลอดภัย**: IIS log ไม่เก็บเนื้อหา POST, หลายเครื่องไม่ได้เปิด audit การสร้าง process
  และ collector ไม่คัดลอกไฟล์ exe/dll (ตรวจได้แค่ hash) ควรดู EDR และ firewall / proxy log ประกอบ
- ผลลัพธ์มีข้อมูลภายใน เช่น web.config, log และชื่อบัญชี ให้เก็บเป็นข้อมูลลับของเหตุการณ์ **และห้าม commit ขึ้น repo นี้**
- ถ้าต้องเก็บ memory / disk image ให้เก็บก่อนรัน collector
- ถ้าพบ `Compiled payload` ให้เก็บไฟล์ใน `Temporary ASP.NET Files` บนเครื่องเป็นหลักฐาน (collector คัดลอกไว้ให้แล้วใน `tempaspnet\content\`)
- **patch อย่างเดียวไม่พอ** ถ้าเครื่องเคยถูกโจมตีสำเร็จ ต้องเปลี่ยน machineKey / AutoGenKeys และ secret ใน web.config ด้วย
- ตาราง build ของ patch อ้างอิงจากรายงานสาธารณะเดือน ธ.ค. 2026 ควรเทียบกับ advisory ของ Microsoft อีกครั้ง

## ประวัติเวอร์ชัน

| เวอร์ชัน | รายละเอียด |
|---|---|
| v2.0.0 | เพิ่มแบบ 2 ขั้นตอน: `Collect-IRData.ps1` (ไม่มีกฎตรวจจับ ไม่ติด antivirus) + `Analyze-IRData.ps1` (วิเคราะห์นอกเครื่อง) พร้อม `run_collect*.cmd` / `run_analyze.cmd` และแพ็กเกจ collector แยก |
| v1.0.1 | สคริปต์แสดงหมายเลขเวอร์ชัน, README เพิ่มส่วนดาวน์โหลด / SHA-256 / Unblock-File |
| v1.0.0 | เวอร์ชันแรก (`Invoke-IRTriage.ps1` แบบขั้นตอนเดียว) |

## แหล่งอ้างอิง

- Huntress – NemesIIS exploitation: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Field Effect – Mass exploitation of NemesIIS: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Recon InfoSec – NemesIIS in the wild: https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- ThreatDefence – NemesIIS patching and hunting: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- Searchlight Cyber – NemesIIS write-up: https://www.slcyber.io/research/nemesiis-writeup
- Kudelski Security – iis2bleed: https://kudelskisecurity.com/research/iis2bleed
