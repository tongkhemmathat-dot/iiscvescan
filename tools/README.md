# tools/: เครื่องมือเสริมสำหรับทีม IR (NemesIIS CVE-2026-142748)

เครื่องมือชุดนี้ใช้ร่วมกับ `Collect-IRData.ps1` / `Analyze-IRData.ps1` และได้มาจากการตอบสนองเหตุการณ์จริง แบ่งเป็น 3 กลุ่ม:

| กลุ่ม | ไฟล์ | รันที่ไหน |
|---|---|---|
| **A. ดึงข้อเท็จจริงจาก collection** (สำหรับวิเคราะห์ หรือป้อนให้ AI agent) | `Invoke-IRFacts.ps1`, `ir_facts.py`, `Get-IREventFacts.ps1`, `attacked_paths.py` | เครื่อง analyst |
| **B. เฝ้าระวัง / สแกนทุกเครื่อง** | `Watch-NemesIIS.ps1` | เซิร์ฟเวอร์ IIS ทุกเครื่อง (รวม 2012 R2) |
| **C. เก็บหลักฐาน memory โดยไม่ต้องหยุดระบบ** | `Dump-W3wp.ps1` | เซิร์ฟเวอร์ที่สงสัยว่ามีโค้ดใน memory |
| (ตัวอย่าง) Claude Code agents | `agents/ir-extractor.md` (Haiku), `agents/ir-analyst.md` (Sonnet) | เครื่อง analyst |

ทุกสคริปต์**อ่านอย่างเดียว** และไม่รันเนื้อหาจากหลักฐาน (log, script block และไฟล์ถือว่าเป็นข้อมูลที่ผู้โจมตีควบคุมได้) ยกเว้น `Watch-NemesIIS.ps1 -Install` ที่สร้าง scheduled task และ `Dump-W3wp.ps1` ที่สร้างไฟล์ dump

---

## A. ดึงข้อเท็จจริงจาก collection (`Invoke-IRFacts.ps1`)

แปลง `IR_Collect_<HOST>_*.zip` (หลายร้อย MB) เป็นสรุปข้อเท็จจริงขนาดประมาณ 30–70 KB เพื่อให้คนหรือ AI วิเคราะห์ได้เร็วและใช้ token น้อย

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-IRFacts.ps1 -Zip C:\case\IR_Collect_HOST_20261212_103335.zip
```
ต้องใช้ Python 3 (`python` ใน PATH) โครงโฟลเดอร์ของเคส (โฟลเดอร์แม่ของ `tools\`) จะเป็นดังนี้:
```
evidence\<HOST>\<zip>                         zip ต้นฉบับ (สคริปต์คัดลอกมาให้)
analysis\<HOST>\<collection>_analysis\_collected\   ไฟล์ที่แตกจาก zip
facts\<HOST>\<collection>\                    ผลลัพธ์
```
| ไฟล์ผลลัพธ์ | เนื้อหา |
|---|---|
| `facts_iis.md` | parse IIS W3C log แบบอ่าน `#Fields` ทุกครั้ง (รองรับ log ที่เปลี่ยนชุด field กลางไฟล์ และ stem ที่มีช่องว่าง) สรุปตาม IP, **ทุกบรรทัด 200/500 พร้อม payload**, สำเร็จครั้งสุดท้ายต่อ WinSxS version, คำขอตามหลังของ IP ที่สำเร็จ และแพตเทิร์น iis2bleed |
| `facts_events.md` | PowerShell 400 (**ถอดรหัส `-EncodedCommand` ให้**), 4104 (ตัด module noise และรวมตัวที่ซ้ำ), Defender, 7045, 4624/4625 (แจ้ง **PUBLIC IP**), 1149, 1309, BITS และช่วงเวลาที่ log แต่ละตัวครอบคลุม |
| `facts_files.md` | ข้อมูลเครื่อง/แพตช์, ไฟล์ใน drop dir, ชื่อไฟล์ campaign ที่รู้จัก, payload ใน Temporary ASP.NET, persistence, TCP ขาออก, **รายการความลับ (แสดงแค่ชื่อ ไม่แสดงค่า)** |
| `nem.csv` | ทุกบรรทัด NemesIIS ที่ parse แล้ว |
| `ps4104_full.txt` | เนื้อหา script block เต็ม |

`attacked_paths.py` สร้าง CSV ของทุก path ที่เกี่ยวกับการโจมตี (payload / webshell ที่ถูกคอมไพล์ พร้อมประเภทของ payload, ไฟล์ output ของคำสั่ง, คำขอ IIS ที่สำเร็จ):
```
python -I tools\attacked_paths.py <analysis\HOST\...\_collected> <HOST> attacked_paths.csv
```

### หลักการอ่านผล (ได้จากเหตุการณ์จริง)
- **HTTP 500 ไม่ได้แปลว่าล้มเหลว:** ถ้า time-taken ตรงกับเวลาของ PowerShell 400 หรือเวลาไฟล์ แปลว่าคำสั่งรันแล้ว (เวลาเริ่มของคำขอ = เวลาใน log ลบ time-taken)
- NemesIIS ที่ได้ 200 และใช้เวลา ≥ ~900 ms แปลว่าคอมไพล์และรันแล้ว, 404 คือ WinSxS version ไม่ตรง, 400 คือแพตช์แล้ว
- script block ที่รันในชื่อ `IIS APPPOOL\…` (S-1-5-82-…) **โดยไม่มีคำขอ IIS ที่จับคู่ได้** บ่งชี้ว่ามี implant ทำงานอยู่
- `Temporary ASP.NET Files\root\…\App_Web_default*.dll` คือหลักฐานว่าโค้ดถูกรันบนเครื่อง แม้ IIS log จะถูก rotate ไปแล้ว
- payload `Assembly.Load(WebClient.DownloadData(...))` ที่ถูกคอมไพล์ไม่กี่วินาทีก่อน `App_Web_<hex>.aspx` คือรูปแบบการวาง webshell

### Claude Code agents (ลดการใช้ token)
`agents/` คือตัวอย่าง subagent: **ir-extractor (Haiku)** รัน `Invoke-IRFacts.ps1` แล้วสรุป fact sheet ส่วน **ir-analyst (Sonnet)** ตัดสินผลและแยก CONFIRMED กับ UNCERTAIN ให้คัดลอกไปไว้ที่ `<case>\.claude\agents\` แล้วแทน `<CASE>` ด้วย path ของโฟลเดอร์เคส ขั้น extractor ต้องตั้ง timeout ของคำสั่งเป็น 600000 ms เพราะขั้นอ่าน event log ใช้เวลาหลายนาที

---

## B. เฝ้าระวัง / สแกนทุกเครื่อง (`Watch-NemesIIS.ps1`)

ใช้ได้กับ **Windows Server 2012 R2 (PowerShell 4.0) ขึ้นไป** ต้องรันในสิทธิ์ Administrator

| ตรวจ | ALERT เมื่อ |
|---|---|
| แพตช์ `System.Web.dll` (fixed 4.7.4152 / 4.8.4813 / 4.8.9366 / 4.8.10011) | ยังไม่แพตช์, มี reboot ค้าง, หรือเป็น **2012/2012 R2 ซึ่ง Microsoft ไม่มีแพตช์ให้** |
| `Temporary ASP.NET Files` | มี payload `default.aspx.*` ใหม่ หรือหน้า `App_Web_<name>.aspx` ใหม่ (webshell) |
| webroot ทุก vdir | มี `.aspx/.ashx/.asmx/.asp` ใหม่หรือถูกแก้ |
| IIS log ตั้งแต่รอบก่อน | คำขอ NemesIIS ได้ 200/500 |
| artefact ที่รู้จัก | `winsvc.exe`, `ProgramData\b`, `Temp\W<digits>`, `o`/`e`/`nn.txt`, task/Run `WinComponent`, `cosdjzzt.sys` |
| process / network | w3wp spawn `cmd`/`powershell`/`mshta`…, การเชื่อมต่อไป IP ใน blocklist |
| 7045 / scheduled task | service ใหม่ในโฟลเดอร์ที่น่าสงสัย, driver ชื่อสุ่ม, task ใหม่ |
| EDR | CrowdStrike / Trend หยุดทำงาน |

ตรวจด้วยว่ามี request-filtering deny rule ของ NemesIIS หรือยัง

```cmd
:: สแกนครั้งเดียวย้อนหลัง (ไล่ทุกเครื่อง) ส่งผลเข้า share กลาง
powershell -NoProfile -ExecutionPolicy Bypass -File \\fileserver\IR$\Watch-NemesIIS.ps1 -SinceDate 2026-12-07 -OutDir \\fileserver\IR$\results

:: เฝ้าระวังรายชั่วโมง (scheduled task เป็น SYSTEM, 30 วัน)
powershell -NoProfile -ExecutionPolicy Bypass -File C:\IRWatch\Watch-NemesIIS.ps1 -Install
powershell -NoProfile -ExecutionPolicy Bypass -File C:\IRWatch\Watch-NemesIIS.ps1 -Uninstall
```
ตัวเลือก: `-BlocklistFile <file>` (เพิ่ม IP), `-LookbackHours 24`, `-Scan` (ไม่อ่านหรือเขียน state), `-NoEvent`

ผลลัพธ์:
- `scan_|watch_<HOST>_<date>.log`
- `ALERT_<HOST>_<time>.txt`
- **`summary.csv`** (1 แถวต่อเครื่องต่อรอบ ใช้ดูภาพรวมทั้ง fleet)
- Application event (source `IRWatch`, ID 901 = alert, 900 = ปกติ)
- exit code 2 เมื่อมี ALERT

### ป้องกันชั่วคราวระหว่างรอแพตช์ หรือบน 2012 R2
```cmd
%windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyUrlSequences.[sequence='aspnet_webadmin']" /commit:apphost
%windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyUrlSequences.[sequence='WinSxS']" /commit:apphost
%windir%\system32\inetsrv\appcmd.exe set config -section:system.webServer/security/requestFiltering /+"denyUrlSequences.[sequence='(X(A))']" /commit:apphost
```
ทดสอบแอปหลังตั้งค่าทุกครั้ง วิธีนี้**ใช้แทนแพตช์ไม่ได้** ควรจำกัด traffic ขาออกของเซิร์ฟเวอร์ IIS ร่วมด้วย

---

## C. dump memory ของ w3wp โดยไม่ต้องหยุดระบบ (`Dump-W3wp.ps1`)

ใช้ Sysinternals **ProcDump `-r`** (clone process ด้วย PssCaptureSnapshot แล้ว dump ตัว clone) ทำให้ w3wp ตัวจริงหยุดแค่เสี้ยววินาที และไม่ kill, recycle หรือ restart process ใช้ได้บน 2012 R2 ขึ้นไป

```cmd
powershell -NoProfile -ExecutionPolicy Bypass -File Dump-W3wp.ps1 -OutDir E:\IR_dump -AppPool DefaultAppPool
```
- วาง `procdump64.exe` (ดาวน์โหลดจาก Microsoft Sysinternals) ไว้ข้างสคริปต์ หรือใช้ `-ProcDump <path>`
- **แจ้ง SOC ก่อน** เพราะ EDR อาจบล็อกการ dump อีกทางคือใช้ฟีเจอร์ของ EDR เอง (CrowdStrike RTR `memdump`)
- เขียนลงดิสก์อื่นหรือ share เพราะไฟล์มีขนาด 0.5–4 GB ต่อ process **ห้าม recycle หรือ `iisreset` ก่อน dump**
- ผลลัพธ์คือ `w3wp_<pool>_<pid>_<time>.dmp` และ `dump_manifest.csv` (SHA256, ระยะเวลา, process ยังทำงานอยู่หรือไม่)
- dump มี secret และ session ของผู้ใช้อยู่ข้างใน ต้องบีบอัดและใส่รหัสผ่านก่อนย้าย
