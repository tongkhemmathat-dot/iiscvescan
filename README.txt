=====================================================================
 IR Triage - สคริปต์ตรวจสอบเครื่อง Windows ที่สงสัยว่าถูกเจาะระบบ
 https://github.com/tongkhemmathat-dot/iiscvescan  (เวอร์ชัน 2.0.0)
=====================================================================

0. เลือกวิธีใช้
---------------------------------------------------------------------
  แบบ A - 2 ขั้นตอน (แนะนำ / ใช้เมื่อ antivirus บล็อกสคริปต์)
    ขั้นที่ 1 บนเครื่องที่จะตรวจ:  Collect-IRData.ps1
              (run_collect.cmd / run_collect_nemesiis.cmd)
              เก็บข้อมูลดิบอย่างเดียว ไม่มีกฎตรวจจับในตัว จึงไม่ติด antivirus
              ได้ไฟล์ C:\IR_Collect_<ชื่อเครื่อง>_<วันเวลา>.zip
    ขั้นที่ 2 บนเครื่องผู้วิเคราะห์:  Analyze-IRData.ps1
              (ลาก zip จากขั้นที่ 1 มาวางบน run_analyze.cmd)
              ได้ผลที่ <ชื่อ zip>_analysis\  ใช้ไฟล์ชื่อเดียวกับแบบ B
              (summary.txt, FINDINGS.csv ฯลฯ ตามข้อ 6)
              ต้องใช้ Windows + PowerShell 5.1 ขึ้นไป ไม่ต้องเป็น Administrator
              แก้ ioc.txt แล้ววิเคราะห์ซ้ำได้ ไม่ต้องกลับไปเก็บข้อมูลใหม่

  แบบ B - ขั้นตอนเดียว:  Invoke-IRTriage.ps1
              (run_triage.cmd / run_triage_nemesiis.cmd)
              เก็บและวิเคราะห์บนเครื่องเป้าหมายในครั้งเดียว
              ถ้าขึ้น "ScriptContainedMaliciousContent" = antivirus บล็อก
              ให้เปลี่ยนไปใช้แบบ A  (อย่าปิดหรือหลบ antivirus)

  แพ็กเกจในหน้า Releases
    iiscvescan-collector-v*.zip  สำหรับเครื่องเป้าหมาย (เฉพาะตัวเก็บข้อมูล)
    iiscvescan-v*.zip            ชุดเต็ม สำหรับเครื่องผู้วิเคราะห์

  หัวข้อ 1-8 ด้านล่างอธิบายสิ่งที่ตรวจ ตัวเลือก และการอ่านผล ซึ่งใช้ได้กับทั้ง 2 แบบ
  ตัวเลือกของ Collect-IRData.ps1 เหมือนกับข้อ 4 (ยกเว้นตัวเลือก IOC ซึ่งใส่ตอนวิเคราะห์)
  และมี -NoWebContent เพิ่ม (ไม่คัดลอกไฟล์สคริปต์/config จาก web root)

1. ใช้ทำอะไร
---------------------------------------------------------------------
ใช้ตรวจเครื่อง Windows ทุกเครื่อง (โดยเฉพาะเว็บเซิร์ฟเวอร์ IIS) เพื่อตอบ 2 คำถาม

  (1) มีการวางไฟล์ / ฝัง backdoor ไว้ในเครื่องหรือไม่
      - webshell ใน web root (.aspx .ashx .asmx .config ฯลฯ)
      - โค้ดที่ถูกฉีดเข้าไปแล้ว ASP.NET คอมไพล์ไว้ (Temporary ASP.NET Files)
      - ไฟล์ exe/dll/bat/ps1 ใหม่ในโฟลเดอร์ที่ผู้โจมตีนิยมใช้
        (ProgramData, Temp, Users\Public ฯลฯ)
      - Scheduled Task, Service, Run key, WMI subscription, IIS module,
        บัญชีผู้ใช้, Defender exclusion ที่ถูกสร้างหรือแก้ไข
      - artefact ที่รู้จักของแคมเปญ NemesIIS (o_xxxxxx.txt, KB*.tmp, gp.exe,
        _vti_*.aspx, ProgramData\netsvc, miner netsrv.exe / nm-helper.exe,
        task WinComponent / WinWatchdog ฯลฯ) แม้จะสร้างไว้นอกช่วงเวลาที่ตรวจ

  (2) มีร่องรอยการขโมยข้อมูลหรือไม่
      - ไฟล์ zip/rar/7z/bak/sql/dmp ที่ถูกสร้างขึ้นใหม่ (เตรียมส่งออก)
      - เครื่องมือส่งข้อมูล / ควบคุมเครื่องจากระยะไกล
        (rclone, winscp, anydesk, ngrok, mimikatz ฯลฯ)
      - การเชื่อมต่อออกไปยัง IP ใน IOC, การดาวน์โหลด/อัปโหลดผ่าน BITS
      - การ dump รหัสผ่าน (lsass, SAM)
      - การ backup ฐานข้อมูล / การเปิด xp_cmdshell ใน SQL Server
      - machineKey ที่ระบุไว้ใน web.config และรหัสผ่านที่เขียนไว้ใน Description
        ของบัญชี (ข้อมูลที่ผู้โจมตีขโมยไปใช้ต่อได้)

  และตรวจ IIS log หารูปแบบการโจมตีทั่วไป (ไม่ต้องมี IOC ก็ใช้ได้)
      - ASP.NET path-compilation injection (NemesIIS) และ PoC/scanner สาธารณะ
      - การสั่งรันคำสั่ง / ใช้ webshell (cmd /c, powershell, whoami ...)
      - Log4Shell, ProxyShell/ProxyLogon, Telerik upload, ชื่อ webshell ที่รู้จัก
      - SQL injection, path traversal, การหาไฟล์สำคัญ (web.config, .env ...)
      - รูปแบบ iis2bleed: 404 ของชื่อไฟล์แบบ 8.3 (เช่น WEB~1.CON) แล้วตามด้วย 206
      ถ้า request ที่เป็นอันตรายได้ผลตอบกลับ 2xx = มีแนวโน้มว่าโจมตีสำเร็จ (HIGH)

  ตรวจสถานะ patch ของ NemesIIS (CVE-2026-142748) และ iis2bleed (CVE-2026-145705)
      - เวอร์ชัน System.Web.dll เทียบกับเวอร์ชันที่แก้แล้ว / ต้อง restart หรือไม่
      - build ของ OS / HTTP.sys เทียบกับที่แก้แล้ว, HTTP/2 / HTTP/3 เปิดอยู่หรือไม่

  พร้อมเก็บ IIS log ดิบตามช่วงเวลาที่ตรวจ (ค่าเริ่มต้น 3 วัน, ทุก site + HTTPERR) ไว้ใน iis_logs\

*** สคริปต์อ่านอย่างเดียว ไม่ลบ ไม่แก้ไข ไม่ติดตั้งอะไรในเครื่อง ***
    สิ่งเดียวที่เขียนคือโฟลเดอร์ผลลัพธ์


2. เครื่องที่รองรับ
---------------------------------------------------------------------
- Windows 7 / Windows Server 2008 R2 ขึ้นไป จนถึง Windows 11 / Server 2025
- PowerShell 2.0 ถึง 5.1 และ PowerShell 7
- Windows ทุกภาษา
- เครื่องที่มีหรือไม่มี IIS / SQL Server ก็ใช้ได้
  (ส่วนที่ไม่เกี่ยวข้องจะถูกข้ามไปเอง)
- ถ้าเปิดด้วย PowerShell 32 บิต สคริปต์จะสลับไปใช้ 64 บิตให้เอง


3. วิธีใช้
---------------------------------------------------------------------
ดาวน์โหลดแพ็กเกจพร้อมใช้ (zip) ได้ที่
  https://github.com/tongkhemmathat-dot/iiscvescan/releases/latest
  - ตรวจไฟล์: Get-FileHash .\iiscvescan-v*.zip -Algorithm SHA256
    แล้วเทียบกับค่า SHA-256 ในหน้า Release
  - ถ้า Windows บล็อกไฟล์ที่ดาวน์โหลดมา: Unblock-File .\iiscvescan-v*.zip
    แล้วค่อยแตกไฟล์

วิธีที่ 1 (ง่ายที่สุด แนะนำ)
  1) คัดลอกไฟล์ทั้งหมดไปไว้ในโฟลเดอร์เดียวกันบนเครื่องที่จะตรวจ เช่น C:\IR\
        - Invoke-IRTriage.ps1
        - run_triage.cmd
        - ioc.txt          (ไม่บังคับ: รายการ IOC ของเหตุการณ์ ดูข้อ 5)
  2) คลิกขวาที่ run_triage.cmd แล้วเลือก "Run as administrator"
  3) รอจนขึ้นคำว่า Done (ประมาณ 2-20 นาที ขึ้นกับจำนวนไฟล์และขนาด IIS log)
  4) นำไฟล์ zip ที่ได้กลับมาวิเคราะห์
        C:\IR_Triage_<ชื่อเครื่อง>_<วันเวลา>.zip

  หมายเหตุ: run_triage.cmd เปิด debug log (-DebugLog) ให้อัตโนมัติ

  ตรวจ NemesIIS / iis2bleed (CVE-2026-142748 / CVE-2026-145705):
  ใช้ run_triage_nemesiis.cmd แทน จะตรวจและเก็บ IIS log ตั้งแต่ 2026-12-07 00:00 UTC
  (1 วันก่อนช่องโหว่ประกาศ) เพื่อให้ครอบคลุมการโจมตีครั้งแรก

วิธีที่ 2 (สั่งเองจาก PowerShell ที่เปิดแบบ Run as administrator)
  cd C:\IR
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-IRTriage.ps1 -DebugLog


4. ตัวเลือก (ใส่ต่อท้าย run_triage.cmd ได้เหมือนกัน)
---------------------------------------------------------------------
  -Days 3
        ช่วงเวลาที่ตรวจ = ย้อนหลัง N วันจากตอนที่รัน (ค่าเริ่มต้น 3 วัน)

  -SinceUtc "2026-12-09 19:00"
        กำหนดเวลาเริ่มต้นเอง (เวลา UTC = เวลาไทย - 7 ชั่วโมง)
        ถ้าใส่ตัวนี้ จะไม่ใช้ -Days

  -IisLogDays 3
        จำนวนวันย้อนหลังของ IIS log ที่จะคัดลอกเก็บ
        (ค่าเริ่มต้น = เท่ากับช่วงเวลาที่ตรวจ, ใส่ 0 = ไม่คัดลอก)

  -MaxIisLogMB 2048
        ขนาดสูงสุดของ IIS log ที่คัดลอก (MB) เก็บไฟล์ใหม่สุดก่อน

  -IisLogDir "D:\IISLogs"
        โฟลเดอร์ IIS log เพิ่มเติม (กรณีย้าย log ไปไว้ที่อื่น)

  -IocFile "D:\case\ioc.txt"
        ไฟล์ IOC (ค่าเริ่มต้นใช้ ioc.txt ที่อยู่ข้างสคริปต์ ถ้ามี)

  -IocIp "1.2.3.4,5.6.7.8"   /   -IocString "evil.bat,badword"
        เพิ่ม IOC จากบรรทัดคำสั่ง

  -AllDrives
        สแกนไฟล์ใหม่ในทุกไดรฟ์ (ละเอียดกว่า แต่ใช้เวลานาน)

  -OutDir "E:\IR_SERVER01"
        เปลี่ยนที่เก็บผลลัพธ์ เช่น เก็บลง USB

  -DebugLog
        เก็บ debug.log สำหรับปรับแต่งกฎการตรวจจับ

  ตัวอย่าง:
    run_triage.cmd -Days 7
    run_triage.cmd -SinceUtc "2026-12-09 19:00" -IisLogDays 5
    run_triage.cmd -AllDrives -IocIp "180.71.194.241"


5. ไฟล์ IOC (ioc.txt)
---------------------------------------------------------------------
- วางไว้ข้างสคริปต์ แล้วสคริปต์จะอ่านให้อัตโนมัติ
- 1 บรรทัด = 1 ค่า, ขึ้นต้นด้วย # = หมายเหตุ
- ค่าที่เป็น IPv4 จะถูกใช้เป็น IP IOC (ค้นใน IIS log, การเชื่อมต่อ, DNS, firewall log)
- ค่าอื่น ๆ จะถูกใช้เป็นชื่อไฟล์ / ข้อความ (ค้นในชื่อไฟล์, เนื้อไฟล์, IIS log)
- ไม่มีไฟล์นี้ก็รันได้ สคริปต์จะใช้กฎตรวจจับทั่วไปอย่างเดียว

ioc.txt ที่แนบมา คือ IOC สาธารณะของ NemesIIS (CVE-2026-142748) ธ.ค. 2026
ถ้าใช้กับเหตุการณ์อื่น ให้เพิ่ม/แก้/ลบไฟล์นี้ได้ตามต้องการ


6. การอ่านผล
---------------------------------------------------------------------
เปิดไฟล์นี้ก่อน
  summary.txt   สรุปผลทั้งหมด เรียงตามความรุนแรง
  FINDINGS.csv  รายการเดียวกัน ในรูปแบบ Excel

ระดับความรุนแรง
  HIGH    ต้องตรวจสอบทันที เช่น webshell, payload ที่คอมไพล์ไว้,
          request โจมตีใน IIS log ที่ได้ 2xx, ไฟล์ตรงกับ IOC,
          persistence ใหม่, เชื่อมต่อไป C2, ไฟล์ที่อาจเตรียมส่งออก,
          รหัสผ่านที่เขียนไว้ใน Description ของบัญชี
  MEDIUM  ควรตรวจว่าเป็นของปกติหรือไม่ (รวมถึงความพยายามโจมตีที่ไม่สำเร็จ)

ไฟล์อื่นในโฟลเดอร์ผลลัพธ์
  iis_exploit_lines.csv      บรรทัดใน IIS log ที่ตรงกฎ แยกคอลัมน์ วันเวลา IP
                             method URL query status time-taken และชื่อกฎ
  iis_logs\                  IIS log ดิบย้อนหลัง N วัน (ทุก site + HTTPERR)
  iis_logs_manifest.csv      รายการไฟล์ log ที่คัดลอก พร้อมขนาดและ SHA256
  files_new_or_modified.csv  ไฟล์ที่ถูกสร้าง/แก้ไขในช่วงเวลา (มี SHA256)
  webroot_scripts.csv        ไฟล์สคริปต์ใน web root และผลสแกน webshell
  temp_aspnet_files.csv      ไฟล์ที่ ASP.NET คอมไพล์ (หลักฐานการรันโค้ด)
  tools_on_disk.csv          เครื่องมือ remote/exfil ที่พบในเครื่อง
  scheduled_tasks.csv        Scheduled Task ทั้งหมด
  services.csv               Service ทั้งหมด
  autoruns_registry.csv      Run key, Startup folder, IFEO
  wmi_subscriptions.csv      WMI persistence
  local_users.csv            บัญชีผู้ใช้ในเครื่อง
  local_admins.csv           สมาชิกกลุ่ม Administrators
  processes.csv              process ที่กำลังทำงาน
  tcp_connections.csv        การเชื่อมต่อเครือข่าย ณ ตอนที่รัน
  dns_cache.csv              DNS cache
  eventlog_timeline.csv      event สำคัญเรียงตามเวลา (เวลา UTC)
  failed_logons.csv          การ login ล้มเหลว
  sql_errorlog_hits.csv      การ backup ฐานข้อมูล / การเปลี่ยน config ของ SQL
  evtx\                      สำเนา Windows Event Log ดิบ
  hostinfo.txt               ข้อมูลเครื่อง, hotfix ล่าสุด และสถานะ patch / การเปิดรับ
                             ช่องโหว่ (หัวข้อ Vulnerability / exposure status)
  defender_exclusions.csv    รายการ exclusion ของ Microsoft Defender
  auditpol.txt               นโยบาย audit (บอกว่าเครื่องเก็บ event อะไรได้บ้าง)
  pshistory_*.txt            ประวัติคำสั่ง PowerShell ของผู้ใช้แต่ละคน

ไฟล์สำหรับ debug และปรับแต่งกฎ
  debug.log     รายละเอียดการทำงานทุกขั้น จำนวนไฟล์ที่ตรวจ เหตุผลที่ข้าม
                หรือแจ้งเตือนแต่ละรายการ และ Event Log มีข้อมูลย้อนหลัง
                ครอบคลุมช่วงที่ตรวจหรือไม่ (coversWindow)
  errors.log    error ทั้งหมดที่เกิดระหว่างรัน (ปกติจะถูกซ่อนไว้)
  timings.csv   เวลาที่ใช้ในแต่ละขั้น
  console.log   ข้อความทั้งหมดที่แสดงบนหน้าจอ

ให้ AI ช่วยวิเคราะห์ต่อ: แนบ AI_ANALYSIS_GUIDE.md ไปพร้อมกับ zip ผลลัพธ์


7. ข้อควรระวัง
---------------------------------------------------------------------
- ต้องรันแบบ Administrator ไม่อย่างนั้นจะอ่าน Security log
  และโฟลเดอร์ของผู้ใช้อื่นไม่ได้ (ผลจะไม่ครบ)
- EDR / Antivirus อาจแจ้งเตือนสคริปต์นี้ เพราะในตัวสคริปต์มีคำค้น
  อย่าง DownloadFile, mimikatz  ควรแจ้งทีม SOC ก่อนรัน
- ถ้าไม่พบรายการ HIGH ไม่ได้แปลว่าเครื่องปลอดภัย
  IIS log ไม่เก็บเนื้อหา POST และหลายเครื่องไม่ได้เปิด audit
  การสร้าง process ต้องดู EDR และ firewall log ประกอบ
- ผลลัพธ์ (รวม IIS log ที่คัดลอก) มีข้อมูลภายในและข้อมูลผู้ใช้
  ให้เก็บเป็นข้อมูลลับของเหตุการณ์ ห้ามส่งออกนอกองค์กร
- IIS log ย้อนหลังอาจมีขนาดใหญ่ ตรวจพื้นที่ว่างของไดรฟ์ C: ก่อน
  หรือใช้ -OutDir ไปไดรฟ์อื่น / ปรับ -MaxIisLogMB
- อย่ารันบนเครื่องที่กำลังเก็บหลักฐาน (memory/disk image) อยู่
  ให้เก็บหลักฐานเสร็จก่อน แล้วค่อยรันสคริปต์
- patch อย่างเดียวไม่พอ ถ้าเครื่องเคยถูกโจมตีสำเร็จ ต้องเปลี่ยน machineKey / AutoGenKeys
  และ secret ใน web.config ด้วย (ผู้โจมตีขโมยคีย์ไปปลอม ViewState ต่อได้)
- ห้ามลบไฟล์ใน Temporary ASP.NET Files ถ้าสคริปต์แจ้ง "Compiled payload"
  ให้คัดลอกเก็บเป็นหลักฐานก่อน


8. ถ้ามีปัญหา
---------------------------------------------------------------------
- ขึ้นหน้าต่าง SmartScreen / "Windows protected your PC" ตอนเปิด .cmd
    -> เลือก More info -> Run anyway หรือสั่ง Unblock-File กับ zip ก่อนแตกไฟล์
- ไม่แน่ใจว่าใช้สคริปต์เวอร์ชันไหน
    -> ดูบรรทัดแรกบนหน้าจอ (IR triage v...) หรือบรรทัด Script ใน hostinfo.txt
       ถ้าไม่มีหมายเลขเวอร์ชัน = เวอร์ชันก่อน 1.0.1 ให้ดาวน์โหลดตัวล่าสุด
- ขึ้น "Please run as Administrator"
    -> คลิกขวา run_triage.cmd แล้วเลือก Run as administrator
- ขึ้นว่า running scripts is disabled
    -> ใช้ run_triage.cmd หรือสั่งด้วย -ExecutionPolicy Bypass ตามวิธีที่ 2
- รันนานมาก
    -> ดูว่าค้างอยู่ขั้นไหนในหน้าจอ (มีเวลากำกับทุกขั้น)
       และส่ง debug.log / timings.csv มาให้ตรวจ
- ไม่มีไฟล์ zip (เครื่องเก่าที่ .NET ต่ำกว่า 4.5)
    -> คัดลอกทั้งโฟลเดอร์ C:\IR_Triage_... มาแทน
- ไม่มี IIS log ใน iis_logs\
    -> IIS อาจเก็บ log ไว้ที่อื่น ใช้ -IisLogDir "<โฟลเดอร์ log>"
- ผลลัพธ์แปลก หรือสงสัยว่ากฎแจ้งเตือนผิด
    -> ส่ง zip ทั้งไฟล์มา โดยเฉพาะ debug.log และ errors.log
