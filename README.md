# iiscvescan – ตรวจเครื่อง Windows / IIS ที่สงสัยว่าถูกเจาะ

[English](README.en.md) | ภาษาไทย

เครื่องมือตรวจเซิร์ฟเวอร์ Windows / IIS ว่าถูกเจาะผ่านช่องโหว่ **NemesIIS (CVE-2026-142748)** หรือ **iis2bleed (CVE-2026-145705)** หรือไม่
**ไม่ลบ ไม่แก้ไข และไม่ติดตั้งอะไรบนเครื่อง** สิ่งเดียวที่สร้างคือไฟล์ zip ผลลัพธ์

---

## วิธีใช้: 2 ขั้นตอน

| ขั้น | ทำที่เครื่องไหน | ทำอะไร | ใช้เวลา |
|:---:|---|---|---|
| **1** | **เครื่องที่สงสัย** (เซิร์ฟเวอร์ IIS) | ดับเบิลคลิก 1 ไฟล์ เพื่อเก็บข้อมูลเป็น zip | หลายนาที |
| **2** | **เครื่องของเรา** (PC ผู้ตรวจ) | ลาก zip ไปวางบน 1 ไฟล์ เพื่ออ่านผล | หลายนาที |

ขั้นที่ 1 แค่**เก็บ**ข้อมูล ขั้นที่ 2 ถึงจะ**วิเคราะห์** แยกกันแบบนี้เพื่อให้ antivirus บนเซิร์ฟเวอร์ไม่บล็อกเครื่องมือ

### ก่อนเริ่ม: ดาวน์โหลด 2 ไฟล์

เข้า **[⬇ หน้า Releases](https://github.com/tongkhemmathat-dot/iiscvescan/releases/latest)** แล้วดาวน์โหลด

| ไฟล์ | ใช้ที่ |
|---|---|
| 📦 `iiscvescan-collector-v*.zip` | ขั้นที่ 1 – เซิร์ฟเวอร์ที่สงสัย |
| 📦 `iiscvescan-v*.zip` | ขั้นที่ 2 – เครื่องของเรา |

---

### ขั้นที่ 1 – เก็บข้อมูลบนเครื่องที่สงสัย

> ต้อง login ด้วยบัญชีที่เป็น **Administrator** ของเครื่องนั้น

1. คัดลอก `iiscvescan-collector-v*.zip` ไปไว้บนเซิร์ฟเวอร์
2. คลิกขวาที่ zip → **Extract All...** → แตกไปที่ `C:\IR\`
3. เปิดโฟลเดอร์ `C:\IR\` แล้ว**คลิกขวา**ที่ไฟล์ **`run_collect_nemesiis.cmd`** → เลือก **Run as administrator**
4. ถ้า Windows ถามว่าอนุญาตไหม ให้กด **Yes**
5. หน้าต่างสีดำจะขึ้นและแสดงความคืบหน้าทีละหัวข้อ (1 ถึง 11) **ไม่ต้องกดอะไร รอจนขึ้น `Done.` และ `Zip:` สีเขียว**

   ![หน้าจอขั้นที่ 1 เมื่อเก็บข้อมูลเสร็จ](docs/img/step1_collect.png)

   <sub>ภาพจากการรันจริงบนเครื่องทดสอบ (เปลี่ยนชื่อเครื่องเป็น SERVER01) เครื่องนี้ไม่มี IIS จึงขึ้น `IIS not installed` บนเซิร์ฟเวอร์จริงจะเห็นรายการ web root และขนาด IIS log ที่คัดลอก</sub>

6. กดปุ่มใดก็ได้เพื่อปิดหน้าต่าง
7. คัดลอกไฟล์ **`C:\IR_Collect_<ชื่อเครื่อง>_<วันเวลา>.zip`** ออกมาที่เครื่องของเรา

✅ **ขั้นที่ 1 เสร็จแล้ว** ไม่ต้องทำอะไรเพิ่มบนเซิร์ฟเวอร์

> ⚠️ ไฟล์ zip มีข้อมูลภายใน เช่น config, รหัสเชื่อมต่อฐานข้อมูล, log และชื่อบัญชี
> **ส่งผ่านช่องทางที่ปลอดภัยเท่านั้น** ห้ามส่งทางอีเมลหรือแชตทั่วไป และห้ามอัปโหลดขึ้นเว็บใดๆ

---

### ขั้นที่ 2 – อ่านผลบนเครื่องของเรา

> ใช้ Windows 10/11 ได้ทันที ไม่ต้องเป็น Administrator

1. คลิกขวาที่ `iiscvescan-v*.zip` → **Extract All...** → แตกไปที่ เช่น `C:\iiscvescan\`
2. วาง zip จากขั้นที่ 1 ไว้ในโฟลเดอร์ เช่น `C:\cases\`
3. **ลากไฟล์ `IR_Collect_*.zip` ไปวางทับไฟล์ `run_analyze.cmd`**
4. รอจนหน้าต่างสีดำแสดงสรุป `HIGH: … MEDIUM: …` และ `Results:` ท้ายหน้าจอ

   ![หน้าจอขั้นที่ 2 เมื่อวิเคราะห์เสร็จ](docs/img/step2_analyze.png)

   <sub>ภาพจากการรันจริงกับ zip ในภาพขั้นที่ 1 (ตัดบรรทัดของหัวข้อ 5–9 ออกเพราะมีข้อมูลส่วนตัวของเครื่องทดสอบ) เครื่องทดสอบเป็น PC ทั่วไป จึงมี HIGH จากโปรแกรมปกติ เช่น OneDrive และ PowerShell ของผู้ใช้ บนเซิร์ฟเวอร์ IIS ผลจะน้อยกว่านี้ และทุกบรรทัดต้องเปิดดูใน `summary.txt` ก่อนสรุป</sub>

5. เปิดโฟลเดอร์ `..._analysis` ที่อยู่ข้าง zip แล้วเปิดไฟล์ **`summary.txt`**

### อ่านผลอย่างไร

| ผลที่เห็น | แปลว่า | ทำอะไรต่อ |
|---|---|---|
| 🔴 **HIGH มากกว่า 0** | พบร่องรอยสำคัญ เช่น webshell, คำสั่งโจมตีที่สำเร็จ, โปรแกรมแปลกปลอม หรือยังไม่ได้ patch | **แจ้งทีม IR / SOC ทันที** และ**อย่าปิดหรือ restart เครื่อง** หลักฐานใน memory จะหายไป |
| 🟠 **มีแต่ MEDIUM** | พบสิ่งที่ต้องดูว่าเป็นของปกติหรือไม่ | ส่ง `summary.txt` ให้ผู้ดูแลระบบช่วยตรวจ |
| 🟢 **HIGH 0, MEDIUM 0** | ไม่พบร่องรอยในข้อมูลที่เก็บมา | ไม่ได้แปลว่าปลอดภัย 100% ควรดู log ของ EDR / firewall ประกอบ |

ทุกกรณี: **ถ้าเครื่องยังไม่ได้ patch ให้ patch ทันที** แต่ถ้าเคยถูกเจาะสำเร็จ patch อย่างเดียวไม่พอ ต้องเปลี่ยนรหัสผ่านและคีย์ด้วย (ดูหัวข้อ [ข้อควรรู้ก่อนสรุปผล](#ข้อควรรู้ก่อนสรุปผล))

### เจอปัญหา?

| อาการ | วิธีแก้ |
|---|---|
| ขึ้น `Please right-click this file and choose "Run as administrator"` | ยังไม่ได้รันแบบ Administrator กลับไปทำข้อ 3 ของขั้นที่ 1 ใหม่ |
| Windows ขึ้นหน้าจอสีฟ้า "Windows protected your PC" | กด **More info** → **Run anyway** หรือคลิกขวาที่ zip → Properties → ติ๊ก **Unblock** ก่อนแตกไฟล์ |
| antivirus บน**เครื่องของเรา**บล็อก `Analyze-IRData.ps1` | เป็นเรื่องปกติ เพราะตัววิเคราะห์มีรายการคำค้นของ malware อยู่ในตัว ขอ IT ยกเว้นเฉพาะโฟลเดอร์ `C:\iiscvescan\` |
| antivirus บน**เซิร์ฟเวอร์**บล็อก | **อย่าปิด antivirus** แจ้ง SOC ให้อนุญาตไฟล์โดยระบุ SHA-256 |
| ไม่ได้ไฟล์ zip (ขึ้น `Zip not created`) | เครื่องเก่ามาก ให้คัดลอก**ทั้งโฟลเดอร์** `C:\IR_Collect_...` ออกมาแทน แล้วลากโฟลเดอร์วางบน `run_analyze.cmd` |
| ไดรฟ์ C: เต็ม | ให้ผู้ดูแลรันด้วยคำสั่ง `run_collect_nemesiis.cmd -OutDir E:\IR` (เปลี่ยนเป็นไดรฟ์ที่มีที่ว่าง) |
| ขึ้น `Not a Collect-IRData.ps1 output` | ลากไฟล์ผิด ต้องลากไฟล์ `IR_Collect_*.zip` เท่านั้น |

---
---

# สำหรับผู้ดูแลระบบและผู้วิเคราะห์

## ตรวจไฟล์ที่ดาวน์โหลด

เทียบ SHA-256 กับค่าในหน้า Release

```powershell
Get-FileHash .\iiscvescan-*.zip -Algorithm SHA256
Unblock-File .\iiscvescan-*.zip
```

| ไฟล์ | ข้างใน |
|---|---|
| `iiscvescan-collector-v*.zip` | `Collect-IRData.ps1`, `run_collect.cmd`, `run_collect_nemesiis.cmd`, `README_COLLECT.txt` (**ไม่มี**กฎตรวจจับ) |
| `iiscvescan-v*.zip` | ทุกไฟล์ใน repo: ตัววิเคราะห์, `ioc.txt`, `Invoke-IRTriage.ps1`, `tools\`, คู่มือ |

## ตัวเลือกของการเก็บข้อมูล (`Collect-IRData.ps1`)

| ไฟล์ | ช่วงเวลาที่เก็บ |
|---|---|
| `run_collect_nemesiis.cmd` | ตั้งแต่ 2026-12-07 00:00 UTC (หนึ่งวันก่อนประกาศช่องโหว่) **แนะนำสำหรับเคสนี้** |
| `run_collect.cmd` | ย้อนหลัง 3 วัน |

ใส่ตัวเลือกต่อท้ายไฟล์ `.cmd` ได้ เช่น

```powershell
.\run_collect.cmd -SinceUtc "2026-12-07 00:00" -OutDir E:\IR
.\run_collect_nemesiis.cmd -IisLogDir D:\IISLogs
```

| ตัวเลือก | ค่าเริ่มต้น | ความหมาย |
|---|---|---|
| `-Days N` | 3 | เก็บย้อนหลัง N วัน (ไม่ใช้ถ้าระบุ `-SinceUtc`) |
| `-SinceUtc "yyyy-MM-dd HH:mm"` | – | เวลาเริ่มต้นแบบ UTC (เวลาไทย = UTC+7) |
| `-IisLogDays N` | เท่าช่วงที่เก็บ | จำนวนวันของ IIS / HTTPERR log ที่คัดลอก (`0` = ไม่คัดลอก) |
| `-MaxIisLogMB N` | 2048 | ขนาดรวมสูงสุดของ log ที่คัดลอก (เก็บไฟล์ใหม่สุดก่อน) |
| `-IisLogDir <โฟลเดอร์>` | – | โฟลเดอร์ IIS log เพิ่มเติม |
| `-AllDrives` | ปิด | ไล่หาไฟล์ใหม่ในทุกไดรฟ์ (ช้า) |
| `-SkipUserProfiles` | ปิด | ไม่ไล่ไฟล์ในโปรไฟล์ผู้ใช้ |
| `-NoWebContent` | ปิด | ไม่คัดลอกสคริปต์ / config จาก web root (เก็บแค่รายชื่อและ hash) |
| `-MaxCopyMB N` | 5 | ขนาดสูงสุดต่อไฟล์ที่คัดลอกจาก web root |
| `-OutDir <โฟลเดอร์>` | `C:\IR_Collect_...` | ที่เก็บผลลัพธ์ |

**ข้อมูลที่เก็บ:** ข้อมูลเครื่องและสถานะ patch, event log (.evtx), IIS / HTTPERR log, IIS config, ไฟล์ใน `Temporary ASP.NET Files` และ web root,
รายชื่อไฟล์ใหม่พร้อม hash, scheduled task, service, autostart, WMI, บัญชีผู้ใช้, process และการเชื่อมต่อเครือข่าย
**ไม่คัดลอก** ไฟล์ exe / dll (เก็บแค่ hash)

ถ้าต้องเก็บ memory หรือ disk image ให้เก็บ**ก่อน**รัน collector (ดู `tools\Dump-W3wp.ps1`)

## การวิเคราะห์ (`Analyze-IRData.ps1`)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Analyze-IRData.ps1 -Path C:\cases\IR_Collect_HOST_20261210_120000.zip
```

| ตัวเลือก | ความหมาย |
|---|---|
| `-Path <zip หรือโฟลเดอร์>` | ผลจากขั้นที่ 1 (บังคับ) |
| `-IocFile <ไฟล์>` | รายการ IOC (ค่าเริ่มต้น `ioc.txt`): IPv4 = IP, 64 hex = SHA-256, อื่นๆ = ข้อความ / ชื่อไฟล์ |
| `-IocIp`, `-IocString` | เพิ่ม IOC จากบรรทัดคำสั่ง |
| `-SinceUtc` | เปลี่ยนช่วงเวลาที่วิเคราะห์ (ค่าเริ่มต้น = ช่วงที่ collector เก็บ) |
| `-OutDir` | ที่เก็บผล (ค่าเริ่มต้น `<zip>_analysis`) |
| `-DebugLog` | เขียน `analysis_debug.log` (`run_analyze.cmd` เปิดให้อยู่แล้ว) |

**วิเคราะห์ซ้ำเมื่อได้ IOC ใหม่** ไม่ต้องกลับไปเก็บใหม่ รันกับ zip เดิมได้เลย

```powershell
.\Analyze-IRData.ps1 -Path C:\cases\IR_Collect_HOST_xxx.zip -IocIp 203.0.113.10 -IocString evil.aspx -OutDir C:\cases\HOST_rerun
```

> **อย่ารันหรือเปิดไฟล์ใดๆ ที่อยู่ใน collection** ด้วยโปรแกรมที่รันโค้ดได้ ไฟล์เหล่านั้นเป็นข้อมูลที่ผู้โจมตีควบคุมได้

### ไฟล์ผลลัพธ์

| ไฟล์ | ดูอะไร |
|---|---|
| **`summary.txt`** | สรุปทั้งหมด เริ่มที่นี่ |
| **`FINDINGS.csv`** | รายการสิ่งที่พบ พร้อมระดับ HIGH / MEDIUM |
| `hostinfo.txt` | ข้อมูลเครื่อง, สถานะ patch, event log ครอบคลุมช่วงเวลาที่สนใจหรือไม่ |
| `iis_exploit_lines.csv` | ทุกบรรทัด IIS ที่ตรงรูปแบบการโจมตี |
| `temp_aspnet_files.csv` | payload / webshell ที่ถูกคอมไพล์ใน `Temporary ASP.NET Files` |
| `webroot_scripts.csv`, `files_new_or_modified.csv` | ไฟล์ใหม่หรือถูกแก้ |
| `scheduled_tasks.csv`, `services.csv`, `autoruns_registry.csv`, `wmi_subscriptions.csv` | persistence |
| `processes.csv`, `tcp_connections.csv` | process และการเชื่อมต่อขณะเก็บ |
| `eventlog_timeline.csv` | timeline จาก event log |

รายละเอียดทุกไฟล์อยู่ใน [README.txt](README.txt) ถ้าต้องการให้ AI ช่วยวิเคราะห์ ให้แนบ [AI_ANALYSIS_GUIDE.md](AI_ANALYSIS_GUIDE.md) ไปกับผลลัพธ์

### เจาะลึกต่อด้วย `tools\Invoke-IRFacts.ps1`

ย่อ collection หลายร้อย MB ให้เหลือสรุปข้อเท็จจริง 30–70 KB (ถอดรหัส PowerShell `-EncodedCommand`, parse IIS log ทุกบรรทัดที่ได้ 200/500, รายชื่อความลับแบบไม่แสดงค่า) ต้องมี Python 3

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-IRFacts.ps1 -Zip C:\case\IR_Collect_HOST_xxx.zip
```

รายละเอียดและตัวอย่าง Claude Code agent อยู่ใน [tools/README.md](tools/README.md)

## ข้อควรรู้ก่อนสรุปผล

- **ไม่พบ HIGH ไม่ได้แปลว่าเครื่องปลอดภัย**: IIS log ไม่เก็บเนื้อหา POST / header, หลายเครื่องไม่ได้เปิด audit การสร้าง process
  และ log อาจถูก rotate ไปแล้ว ควรดู EDR, firewall และ proxy log ประกอบ
- **HTTP 500 ไม่ได้แปลว่าการโจมตีล้มเหลว** ให้เทียบเวลากับ PowerShell event และเวลาของไฟล์
- **patch อย่างเดียวไม่พอ** ถ้าเคยถูกโจมตีสำเร็จ ต้องเปลี่ยน machineKey / AutoGenKeys และ secret ใน web.config ด้วย
- ถ้าพบ `Compiled payload` ให้เก็บไฟล์ใน `Temporary ASP.NET Files` ไว้เป็นหลักฐาน (collector คัดลอกไว้ใน `tempaspnet\content\` แล้ว)
- `ioc.txt` มี IOC สาธารณะ (Huntress, Field Effect, Recon InfoSec, ThreatDefence) และ IP จากการสอบสวนจริง
  ส่วนใหญ่เป็น hosting เช่าที่เปลี่ยนบ่อย **ใช้เป็นเบาะแส ไม่ใช่ข้อพิสูจน์**
- ตาราง build ของ patch อ้างอิงรายงานสาธารณะเดือน ธ.ค. 2026 ควรเทียบกับ advisory ของ Microsoft อีกครั้ง
- ผลลัพธ์เป็นข้อมูลลับของเหตุการณ์ **ห้าม commit ขึ้น repo นี้**

## ทางเลือก: ทำครบในขั้นตอนเดียว (`Invoke-IRTriage.ps1`)

ใช้ได้เมื่อเครื่องเป้าหมายอนุญาตให้รันสคริปต์ที่มีกฎตรวจจับ
แตก `iiscvescan-v*.zip` บนเครื่อง แล้วคลิกขวา `run_triage.cmd` หรือ `run_triage_nemesiis.cmd` → **Run as administrator**
ผลอยู่ที่ `C:\IR_Triage_<ชื่อเครื่อง>_<วันเวลา>.zip` ถ้าขึ้น `ScriptContainedMaliciousContent` ให้กลับไปใช้แบบ 2 ขั้น

## เครื่องมือเสริม (`tools/`)

| ไฟล์ | ใช้ทำอะไร |
|---|---|
| `Invoke-IRFacts.ps1` | ย่อ collection เป็นสรุปข้อเท็จจริง |
| `Watch-NemesIIS.ps1` | สแกนทุกเครื่องครั้งเดียว หรือเฝ้าระวังรายชั่วโมง (Server 2012 R2 ขึ้นไป) |
| `Dump-W3wp.ps1` | dump memory ของ w3wp โดยไม่ต้องหยุดระบบ (ProcDump `-r`) |

## รองรับ

| ส่วน | ระบบ |
|---|---|
| Collector / `Invoke-IRTriage.ps1` | Windows 7 / Server 2008 R2 ถึง Windows 11 / Server 2025, PowerShell 2.0–5.1 และ 7, ทุกภาษา (ถ้าเปิดด้วย PowerShell 32 บิต จะสลับเป็น 64 บิตให้เอง) |
| Analyzer | Windows + PowerShell 5.1 ขึ้นไป (ใช้ `Get-WinEvent` อ่าน .evtx) |

## ประวัติเวอร์ชัน

| เวอร์ชัน | รายละเอียด |
|---|---|
| v2.0.0 | แบบ 2 ขั้นตอน: `Collect-IRData.ps1` (ไม่มีกฎตรวจจับ) + `Analyze-IRData.ps1` (วิเคราะห์นอกเครื่อง), `run_collect*.cmd` / `run_analyze.cmd` และแพ็กเกจ collector แยก |
| v1.0.1 | สคริปต์แสดงเวอร์ชัน, README เพิ่มส่วนดาวน์โหลด / SHA-256 / Unblock-File |
| v1.0.0 | เวอร์ชันแรก (`Invoke-IRTriage.ps1` แบบขั้นตอนเดียว) |

## แหล่งอ้างอิง

- Huntress – NemesIIS exploitation: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Field Effect – Mass exploitation of NemesIIS: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Recon InfoSec – NemesIIS in the wild: https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- ThreatDefence – NemesIIS patching and hunting: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- Searchlight Cyber – NemesIIS write-up: https://www.slcyber.io/research/nemesiis-writeup
- Kudelski Security – iis2bleed: https://kudelskisecurity.com/research/iis2bleed
