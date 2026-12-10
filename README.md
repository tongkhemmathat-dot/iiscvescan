# iiscvescan – สคริปต์ตรวจสอบเครื่อง Windows / IIS ที่สงสัยว่าถูกเจาะ

[English](README.en.md) | ภาษาไทย

สคริปต์ PowerShell แบบ**อ่านอย่างเดียว** สำหรับตรวจเครื่อง Windows ที่สงสัยว่าถูกโจมตี
โดยเน้นเว็บเซิร์ฟเวอร์ IIS และช่องโหว่ IIS ที่ประกาศเมื่อเดือนธันวาคม 2026:

- **NemesIIS – CVE-2026-142748**: .NET Framework / ASP.NET รันโค้ดจากระยะไกลได้โดยไม่ต้องยืนยันตัวตน (มีการโจมตีจริงแล้ว)
- **iis2bleed – CVE-2026-145705**: HTTP.sys รั่วข้อมูลในหน่วยความจำผ่าน HTTP/2 / HTTP/3

สคริปต์ช่วยตอบ 2 คำถาม

1. **มีการวางไฟล์ / ฝัง backdoor ไว้ไหม**
   ตรวจ webshell, payload ที่ ASP.NET คอมไพล์ไว้ใน `Temporary ASP.NET Files`, ไฟล์ exe/script ใหม่ในโฟลเดอร์เสี่ยง,
   Scheduled Task, Service, Run key, WMI, IIS native module, บัญชีผู้ใช้, Defender exclusion
   และ artefact ที่รู้จักของแคมเปญ NemesIIS
2. **มีร่องรอยการขโมยข้อมูลหรือรหัสผ่านรั่วไหม**
   ตรวจไฟล์ archive / DB backup / dump ที่สร้างขึ้นใหม่, เครื่องมือส่งข้อมูลหรือควบคุมเครื่องระยะไกล, การเชื่อมต่อออกภายนอก,
   BITS, การ dump รหัสผ่าน, การ backup / เปลี่ยน config ของ SQL Server, machineKey ใน web.config
   และรหัสผ่านที่เขียนไว้ใน Description ของบัญชี

นอกจากนี้สคริปต์จะ

- **ตรวจสถานะ patch** ของทั้ง 2 CVE: เวอร์ชัน `System.Web.dll`, ต้อง restart ไหม, build ของ OS / HTTP.sys, สถานะ HTTP/2 / HTTP/3
- **ตรวจ IIS log** หารูปแบบการโจมตีทั่วไป: NemesIIS, การสั่งรันคำสั่งผ่าน webshell, Log4Shell, ProxyShell, Telerik, ชื่อ webshell, SQLi, path traversal และรูปแบบ iis2bleed (404 ของชื่อไฟล์แบบ 8.3 แล้วตามด้วย 206)
  request อันตรายที่ได้ผลตอบกลับ **2xx** = มีแนวโน้มว่าโจมตีสำเร็จ (HIGH)
- **คัดลอก IIS / HTTPERR log ดิบ** ในช่วงเวลาที่ตรวจเก็บไว้ พร้อม SHA256 ใช้วิเคราะห์ต่อแบบ offline ได้

> สคริปต์ไม่ลบ ไม่แก้ไข และไม่ติดตั้งอะไรในเครื่อง สิ่งเดียวที่เขียนคือโฟลเดอร์ผลลัพธ์และไฟล์ zip

## รองรับ

Windows 7 / Server 2008 R2 ขึ้นไป จนถึง Windows 11 / Server 2025 ใช้ได้กับ PowerShell 2.0–5.1 และ PowerShell 7 ทุกภาษาของ Windows
ทั้งเครื่องที่มีและไม่มี IIS / SQL Server ถ้าเปิดด้วย PowerShell 32 บิต สคริปต์จะสลับไปใช้ 64 บิตให้เอง

## ดาวน์โหลด

**[⬇ ดาวน์โหลดแพ็กเกจพร้อมใช้ (zip) จากหน้า Releases](https://github.com/tongkhemmathat-dot/iiscvescan/releases/latest)**
แตกไฟล์แล้วรันได้ทันที ไม่ต้องติดตั้งอะไรเพิ่ม

ภายใน zip

```
iiscvescan/
├─ Invoke-IRTriage.ps1        สคริปต์หลัก
├─ run_triage.cmd             ตัวเปิดใช้งาน: ตรวจย้อนหลัง 3 วัน
├─ run_triage_nemesiis.cmd    ตัวเปิดใช้งาน: ตรวจตั้งแต่ 2026-12-07 00:00 UTC
├─ ioc.txt                    IOC สาธารณะของ NemesIIS (แก้ไข/ลบได้)
├─ README.txt                 คู่มือภาษาไทยแบบละเอียด
├─ README.md / README.en.md   คู่มือย่อ ไทย / อังกฤษ
└─ AI_ANALYSIS_GUIDE.md       คู่มือสำหรับให้ AI วิเคราะห์ผล
```

**ตรวจสอบไฟล์ที่ดาวน์โหลด** (แนะนำ): เทียบค่า SHA-256 กับค่าที่แสดงในหน้า Release

```powershell
Get-FileHash .\iiscvescan-v*.zip -Algorithm SHA256
```

**ถ้า Windows บล็อกไฟล์ที่ดาวน์โหลดมา** (ขึ้น SmartScreen หรือถามยืนยันตอนเปิด `.cmd`) ให้ปลดบล็อกก่อนแตกไฟล์
หรือเลือก "More info → Run anyway"

```powershell
Unblock-File .\iiscvescan-v*.zip
```

## วิธีใช้แบบเร็ว

1. แตกไฟล์ zip หรือคัดลอก `Invoke-IRTriage.ps1`, `run_triage.cmd`, `run_triage_nemesiis.cmd` และ `ioc.txt` (ไม่บังคับ) ไปไว้ในโฟลเดอร์เดียวกันบนเครื่องที่จะตรวจ
2. คลิกขวาที่ตัวเปิดใช้งาน แล้วเลือก **Run as administrator**
   - `run_triage.cmd`: ตรวจย้อนหลัง 3 วัน
   - `run_triage_nemesiis.cmd`: ตรวจตั้งแต่ 2026-12-07 00:00 UTC ให้ครอบคลุมการโจมตี NemesIIS / iis2bleed ครั้งแรก
3. รอจนขึ้น `Done` แล้วนำไฟล์ `C:\IR_Triage_<ชื่อเครื่อง>_<วันเวลา>.zip` ไปวิเคราะห์

หรือสั่งเองจาก PowerShell ที่เปิดแบบ Administrator

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -DebugLog
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -Days 7 -AllDrives
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -SinceUtc "2026-12-07 00:00" -IisLogDays 5
```

## ตัวเลือกหลัก

| ตัวเลือก | ค่าเริ่มต้น | ความหมาย |
|---|---|---|
| `-Days N` | 3 | ตรวจย้อนหลัง N วัน (ไม่ใช้ถ้าระบุ `-SinceUtc`) |
| `-SinceUtc "yyyy-MM-dd HH:mm"` | – | เวลาเริ่มต้นแบบ UTC (เวลาไทย = UTC+7) |
| `-IisLogDays N` | เท่าช่วงที่ตรวจ | จำนวนวันของ IIS/HTTPERR log ที่คัดลอก (`0` = ไม่คัดลอก) |
| `-MaxIisLogMB N` | 2048 | ขนาดสูงสุดของ log ที่คัดลอก (เก็บไฟล์ใหม่สุดก่อน) |
| `-IisLogDir <โฟลเดอร์>` | – | โฟลเดอร์ IIS log เพิ่มเติม (กรณีย้าย log ไปที่อื่น) |
| `-IocFile <ไฟล์>` | `ioc.txt` ข้างสคริปต์ | รายการ IOC: IPv4 = IP, 64 hex = SHA-256, ค่าอื่น = ข้อความ/ชื่อไฟล์, `#` = หมายเหตุ |
| `-IocIp`, `-IocString` | – | เพิ่ม IOC จากบรรทัดคำสั่ง (คั่นด้วย comma) |
| `-AllDrives` | ปิด | สแกนไฟล์ใหม่ในทุกไดรฟ์ (ช้า) |
| `-OutDir <โฟลเดอร์>` | `C:\IR_Triage_<host>_<time>` | ที่เก็บผลลัพธ์ |
| `-DebugLog` | ปิด (ตัวเปิดใช้งานเปิดให้) | เขียน `debug.log` ไว้ปรับแต่งกฎ |

## การอ่านผล

เปิด **`summary.txt`** หรือ **`FINDINGS.csv`** ก่อน
- **HIGH** ต้องตรวจทันที เช่น webshell, payload ที่คอมไพล์ไว้, request โจมตีที่ได้ 2xx, ไฟล์ตรงกับ IOC, persistence ใหม่, การเชื่อมต่อไป C2, ยังไม่ได้ patch
- **MEDIUM** ควรตรวจว่าเป็นของปกติหรือไม่

ไฟล์สำคัญอื่นๆ
- `hostinfo.txt`: ข้อมูลเครื่องและสถานะ patch
- `iis_exploit_lines.csv`, `iis_logs\` + `iis_logs_manifest.csv`: ผลตรวจ IIS log และ log ดิบที่คัดลอกมา
- `temp_aspnet_files.csv`, `webroot_scripts.csv`, `files_new_or_modified.csv`: ไฟล์ที่ถูกคอมไพล์ / อยู่ใน web root / สร้างหรือแก้ไขใหม่
- CSV ของ persistence, `processes.csv`, `tcp_connections.csv`, `eventlog_timeline.csv`, `evtx\`
- `debug.log`, `errors.log`, `timings.csv`: สำหรับ debug และปรับกฎ

รายละเอียดทั้งหมดอยู่ใน [README.txt](README.txt)

ถ้าต้องการให้ AI ช่วยวิเคราะห์ ให้แนบ [AI_ANALYSIS_GUIDE.md](AI_ANALYSIS_GUIDE.md) ไปพร้อมกับ zip ผลลัพธ์

## IOC

`ioc.txt` มี IOC สาธารณะของ NemesIIS จาก Huntress, Field Effect, Recon InfoSec และ ThreatDefence (ธ.ค. 2026)
และ IP ที่พบจากการสอบสวนเหตุการณ์จริง ส่วนใหญ่เป็น hosting เช่าที่เปลี่ยนบ่อย **ให้ใช้เป็นเบาะแส ไม่ใช่ข้อพิสูจน์**
แก้ไขหรือลบไฟล์นี้ได้ตามกรณี กฎตรวจจับทั่วไปทำงานได้แม้ไม่มีไฟล์นี้

## ข้อควรระวัง

- ต้องรันแบบ **Administrator** ไม่อย่างนั้นจะอ่าน Security log, Prefetch, BAM และข้อมูลของผู้ใช้อื่นไม่ได้
- EDR / Antivirus อาจแจ้งเตือนสคริปต์ เพราะในตัวมีคำค้น เช่น `DownloadFile`, `mimikatz` ควรแจ้งทีม SOC ก่อนรัน
- ถ้าไม่พบ HIGH **ไม่ได้แปลว่าเครื่องปลอดภัย** เพราะ IIS log ไม่เก็บเนื้อหา POST และหลายเครื่องไม่ได้เปิด audit การสร้าง process
  ควรดู EDR และ firewall / proxy log ประกอบ
- ผลลัพธ์ รวมถึง IIS log ที่คัดลอกมา มีข้อมูลภายในและข้อมูลผู้ใช้ ให้เก็บเป็นข้อมูลลับของเหตุการณ์ **และห้าม commit ขึ้น repo นี้**
- ถ้าต้องเก็บ memory / disk image ให้เก็บก่อนรันสคริปต์ เพราะการรันจะเปลี่ยนเวลาเข้าถึงไฟล์ (LastAccessTime) บางส่วน
- ถ้าพบ `Compiled payload` ให้คัดลอกไฟล์ใน `Temporary ASP.NET Files` เก็บเป็นหลักฐานก่อนลบ
- **patch อย่างเดียวไม่พอ** ถ้าเครื่องเคยถูกโจมตีสำเร็จ ต้องเปลี่ยน machineKey / AutoGenKeys และ secret ใน web.config ด้วย
- ตาราง build ของ patch ในสคริปต์อ้างอิงจากรายงานสาธารณะเดือน ธ.ค. 2026 ควรเทียบกับ advisory ของ Microsoft อีกครั้ง

## ประวัติเวอร์ชัน

| เวอร์ชัน | รายละเอียด |
|---|---|
| v1.0.1 | สคริปต์แสดงหมายเลขเวอร์ชัน (หน้าจอ, `hostinfo.txt`, `debug.log`), README เพิ่มส่วนดาวน์โหลด / ตรวจ SHA-256 / Unblock-File |
| v1.0.0 | เวอร์ชันแรก: ตรวจการวางไฟล์ / persistence / การขโมยข้อมูล, สถานะ patch NemesIIS + iis2bleed, กฎตรวจ IIS log, คัดลอก IIS log |

ดูเวอร์ชันของสคริปต์ที่ใช้รันได้จากบรรทัดแรกบนหน้าจอ หรือ `version:` ใน `hostinfo.txt`
ถ้าผลลัพธ์ไม่มีหมายเลขเวอร์ชัน แสดงว่าเป็นเวอร์ชันก่อน v1.0.1

## แหล่งอ้างอิง

- Huntress – NemesIIS exploitation: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Field Effect – Mass exploitation of NemesIIS: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Recon InfoSec – NemesIIS in the wild: https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- ThreatDefence – NemesIIS patching and hunting: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- Searchlight Cyber – NemesIIS write-up: https://www.slcyber.io/research/nemesiis-writeup
- Kudelski Security – iis2bleed: https://kudelskisecurity.com/research/iis2bleed
