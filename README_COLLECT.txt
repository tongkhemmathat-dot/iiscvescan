=====================================================================
 iiscvescan collector - เก็บข้อมูลจากเครื่องเพื่อนำไปวิเคราะห์
 Collect-IRData.ps1  (https://github.com/tongkhemmathat-dot/iiscvescan)
=====================================================================

[ไทย]
ขั้นที่ 1 (บนเครื่องที่จะตรวจ)
  1) แตกไฟล์ zip นี้ไปไว้ในโฟลเดอร์ เช่น C:\IR\
  2) คลิกขวาแล้วเลือก "Run as administrator"
       run_collect.cmd            เก็บข้อมูลย้อนหลัง 3 วัน
       run_collect_nemesiis.cmd   เก็บตั้งแต่ 2026-12-07 00:00 UTC
                                  (CVE-2026-142748 / CVE-2026-145705)
  3) รอจนขึ้น Done แล้วนำไฟล์นี้ออกจากเครื่อง
       C:\IR_Collect_<ชื่อเครื่อง>_<วันเวลา>.zip

ขั้นที่ 2 (บนเครื่องผู้วิเคราะห์)
  ดาวน์โหลด iiscvescan-v*.zip (ชุดเต็ม) จากหน้า Releases
  แล้วลาก zip จากขั้นที่ 1 มาวางบน run_analyze.cmd

หมายเหตุ
  - สคริปต์นี้อ่านอย่างเดียว ไม่แก้ไขอะไรในเครื่อง และไม่มีส่วนวิเคราะห์ในตัว
  - ต้องรันแบบ Administrator ไม่อย่างนั้นข้อมูลจะไม่ครบ
  - ผลลัพธ์มีข้อมูลภายใน (config, log, ชื่อบัญชี) ให้เก็บเป็นข้อมูลลับ
  - ตัวเลือก: -Days 7, -SinceUtc "2026-12-07 00:00", -IisLogDays 5,
    -MaxIisLogMB 2048, -IisLogDir D:\IISLogs, -AllDrives, -NoWebContent,
    -OutDir E:\IR  (ใส่ต่อท้าย run_collect.cmd ได้)

[English]
Step 1 (on the host): extract this zip, right-click run_collect.cmd (last 3 days)
or run_collect_nemesiis.cmd (from 2026-12-07 00:00 UTC) -> Run as administrator,
then take C:\IR_Collect_<HOST>_<time>.zip off the host.
Step 2 (on the analyst PC): get iiscvescan-v*.zip (full package) from the Releases
page and drag the collection zip onto run_analyze.cmd.
The collector is read-only and contains no analysis logic. The output contains
internal data: handle it as confidential.