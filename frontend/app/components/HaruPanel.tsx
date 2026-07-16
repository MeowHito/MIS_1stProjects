"use client";

// A small launcher + slide-in panel for "Haru", the project's assistant.
// Voice control lives in the Python CLI (haru.py); here it is a lightweight
// presence with guidance. Wiring it to real commands is a later phase.

import { useState } from "react";

export default function HaruPanel() {
  const [open, setOpen] = useState(false);

  return (
    <>
      <button className="haru-launch" onClick={() => setOpen(true)}>
        <span className="haru-dot" />
        Haru
      </button>

      {open && (
        <div className="haru-scrim" onClick={() => setOpen(false)}>
          <aside className="haru-panel" onClick={(e) => e.stopPropagation()}>
            <h2 className="haru-name">Haru</h2>
            <p className="haru-role">Security Audit Assistant</p>
            <div className="haru-body">
              <p>
                สวัสดีค่ะ ฉันคือฮารุ ผู้ช่วยประจำเครื่องมือตรวจสอบความปลอดภัย
                ในเวอร์ชันเว็บนี้ ฉันคอยให้คำแนะนำระหว่างที่คุณเริ่มการสแกน
              </p>
              <p>
                วิธีใช้งาน: กรอก API key ของคุณเองและ URL ของเว็บไซต์ที่{" "}
                <strong>คุณเป็นเจ้าของ</strong> จากนั้นพิมพ์คำว่า{" "}
                <code>ยืนยัน</code> เพื่อรับรองสิทธิ์ แล้วกดเริ่มการสแกน
              </p>
              <p>
                API key จะถูกเข้ารหัสในหน่วยความจำและใช้เฉพาะการสแกนครั้งนี้
                ไม่มีการบันทึกลงฐานข้อมูลใด ๆ
              </p>
            </div>
            <div style={{ marginTop: "auto" }}>
              <button className="btn ghost" onClick={() => setOpen(false)}>
                ปิด
              </button>
            </div>
          </aside>
        </div>
      )}
    </>
  );
}
