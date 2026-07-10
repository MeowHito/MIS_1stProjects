# 🛡️ Agentic Web Security Audit

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.2.0-orange.svg)](#)

เครื่องมือตรวจสอบความปลอดภัยเว็บแอปพลิเคชันแบบอัตโนมัติ ที่ผสาน **AI agent**,
การ **crawl หาพื้นผิวการโจมตี**, การเทียบ **CVE จริง (NVD + EPSS)**, การ **ยืนยันผลด้วย PoC**
เพื่อลดผลบวกลวง และออกรายงานเป็น **HTML สองภาษา (ไทย/อังกฤษ) พร้อมธีมมืด–สว่าง อ่านง่าย ตัวอักษรใหญ่**

> ⚠️ **ใช้กับระบบที่คุณเป็นเจ้าของหรือได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น**
> เครื่องมือนี้ทำ active scanning (ยิง payload, probe ไฟล์) จริง

---

## ✨ ฟีเจอร์หลัก (v0.2)

| # | ฟีเจอร์ | โมดูล | รายละเอียด |
|---|---------|-------|-----------|
| 1 | **Agentic Pentest (ReAct loop)** | `agent.py` | เอเจนต์ดู response แต่ละครั้งแล้วเลือก payload ถัดไปเอง (LLM-guided) แทนการยิง list ตายตัว มี fallback แบบ deterministic เมื่อไม่มี API key |
| 2 | **DOM-XSS + SPA (headless browser)** | `browser.py` | ใช้ Playwright รัน JS จริง ดักจับ `alert()` ที่ execute จริง และตาม route ของ SPA (เปิดด้วย `--browser`, optional) |
| 3 | **Auto-crawl + Attack Surface Mapping** | `crawler.py` | spider ทั้งเว็บเอง หา endpoint / parameter / form รวมถึง endpoint ที่อ้างใน JS (fetch/axios) — ไม่ต้องพิมพ์ URL เอง |
| 4 | **CVE / Exploit Correlation** | `cve.py`, `fingerprint.py` | fingerprint tech stack แล้วเทียบเวอร์ชันกับ **NVD** ผ่าน CPE range จริง + ดึง **EPSS** มาคำนวณ exploitability priority |
| 5 | **False-Positive Reduction (PoC validation)** | `agent.py` | ทุก finding แบบ active/agent จะถูกทดสอบซ้ำด้วย marker/PoC เพื่อยืนยัน (`confirmed` / `false_positive`) ก่อนใส่รายงาน |
| 6 | **Posture Time-series + Regression** | `history.py` | เก็บผลทุกครั้งลง SQLite, แสดงกราฟคะแนนตามเวลา และแจ้งเตือนเมื่อคะแนนตก (ใช้ gate CI/CD ได้) |
| ★ | **รายงาน HTML สองภาษา + ธีม** | `report_html.py` | ไฟล์ HTML เดี่ยว ๆ (ฝัง CSS/JS ครบ) สลับ ไทย/อังกฤษ/สองภาษา และ มืด/สว่าง ตัวอักษรใหญ่ อ่านง่าย |

ยังคงตรวจ **Security Headers, SSL/TLS, Cookies, Information Disclosure, CORS** เหมือนเดิม

---

## 🌸 ฮารุ (Haru) — สั่งงานด้วยเสียง

ผู้ช่วยเสียงที่ให้คุณ **พูดสั่ง** แทนการพิมพ์คำสั่ง พูดคำปลุก **"ฮารุ"** ตามด้วยสิ่งที่ต้องการ

```bash
python haru.py                 # โหมดเสียง (ต้องมีไมโครโฟน)
python haru.py --text          # โหมดพิมพ์ (ทดสอบได้โดยไม่ต้องมีไมค์)
python haru.py --once "ฮารุ รันเทสให้หน่อย"   # สั่งครั้งเดียว
```

**ตัวอย่างคำสั่ง:**

| พูดว่า | ฮารุจะ |
|--------|--------|
| "ฮารุ รันเทสให้หน่อย" | รันการทดสอบเว็บใน `targets.txt` |
| "ฮารุ เปิด microsoft edge" | เปิดโปรแกรมใดก็ได้ที่ติดตั้งไว้ (chrome/edge/firefox/safari/vscode/spotify...) |
| "ฮารุ เปิดรายงาน" | เปิดรายงาน HTML ล่าสุด |
| "ฮารุ เปิดเว็บ example.com" | เปิดเว็บไซต์ |
| "ฮารุ เพิ่มเป้าหมาย example.com" | เพิ่ม URL ลง `targets.txt` |
| "ฮารุ เป้าหมายมีอะไรบ้าง" | อ่านรายการเป้าหมาย |
| "ฮารุ คะแนนล่าสุด" | บอกคะแนนความปลอดภัยล่าสุด |
| "ฮารุ ช่วยเหลือ" / "ฮารุ หยุด" | ดูคำสั่งทั้งหมด / ปิดฮารุ |

**การติดตั้ง (สำหรับโหมดเสียง):**
```bash
# macOS
brew install portaudio
pip install SpeechRecognition PyAudio
```

- **ถอดเสียง:** ใช้ OpenAI Whisper เมื่อมี `OPENAI_API_KEY`, ไม่งั้นใช้ Google STT (ฟรี)
- **เข้าใจคำสั่ง:** ใช้ AI เมื่อมี key (พูดเป็นภาษาธรรมชาติได้), ไม่งั้นจับคีย์เวิร์ดไทย/อังกฤษ
- **พูดตอบ:** เสียงภาษาไทยผ่าน `say` บน macOS (ไม่ต้องติดตั้งเพิ่ม)
- **ความปลอดภัย:** ฮารุทำได้เฉพาะคำสั่งใน**รายการที่อนุญาต**เท่านั้น ไม่รันคำสั่ง shell ตามอำเภอใจ
- ถ้ายังไม่ได้ติดตั้งไมค์/ไลบรารี ฮารุจะ**สลับไปโหมดพิมพ์ให้อัตโนมัติ**

---

## 🚀 การติดตั้ง

```bash
# 1) virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2) dependencies หลัก
pip install -r requirements.txt

# 3) (ตัวเลือก) headless browser สำหรับ DOM-XSS
pip install playwright && python -m playwright install chromium
```

### ตั้งค่า API Key (ตัวเลือก — สำหรับฟีเจอร์ AI)

สร้างไฟล์ `.env` (ถูก ignore โดย git อยู่แล้ว):

```
OPENAI_API_KEY=sk-...          # สำหรับ agent แบบ LLM-guided และบทสรุปผู้บริหารด้วย AI
NVD_API_KEY=...                # (ไม่บังคับ) เพิ่ม rate limit ของ NVD
```

> ถ้าไม่ใส่ `OPENAI_API_KEY` หรือ key ใช้ไม่ได้ เครื่องมือจะ **ทำงานต่อได้ปกติ**
> โดยใช้ตรรกะ deterministic แทน — agent, บทสรุป และรายงานยังออกครบทุกส่วน

---

## ⚡ วิธีใช้งาน

```bash
python audit.py                        # สแกน targets.txt (ไปป์ไลน์เต็ม)
python audit.py -t https://example.com # สแกน URL เดียว
python audit.py --no-agent --no-cve    # เร็วขึ้น (ตรวจ config อย่างเดียว)
python audit.py --browser              # เพิ่ม DOM-XSS ด้วย headless browser
python audit.py --max-pages 20         # จำกัดจำนวนหน้า crawl
```

รายงานถูกเขียนไปที่ `report/security_audit_report.html` — เปิดด้วยเบราว์เซอร์ใดก็ได้
แล้วใช้ปุ่มมุมบนขวาสลับ **ภาษา (EN / ไทย / สองภาษา)** และ **ธีม (สว่าง / มืด)**

### ตัวเลือก CLI

| Flag | ความหมาย |
|------|----------|
| `-t, --target URL` | ระบุ URL (ใส่ซ้ำได้) แทน `targets.txt` |
| `-f, --targets-file` | ไฟล์รายการ URL (ค่าเริ่มต้น `targets.txt`) |
| `-o, --output` | ตำแหน่งไฟล์รายงาน HTML |
| `--no-crawl` | ปิดการ crawl |
| `--no-cve` | ปิดการเทียบ CVE |
| `--no-agent` | ปิดเอเจนต์ pentest |
| `--no-validate` | ปิดการยืนยันผลด้วย PoC |
| `--no-history` | ปิดการเก็บประวัติ/regression |
| `--browser` | เปิด headless DOM-XSS (ต้องมี playwright) |
| `--max-pages N` | จำกัดจำนวนหน้าที่ crawl |

### ใช้เป็นไลบรารีในสคริปต์

```python
from security_audit.config import ScanConfig
from security_audit.core import Auditor

cfg = ScanConfig()
cfg.report_path = "report/my_report.html"
Auditor(cfg).run(["https://example.com"])
```

---

## 🧱 โครงสร้างโปรเจกต์

```
audit.py                     # CLI entrypoint (การสแกน)
haru.py                      # 🌸 entrypoint ผู้ช่วยเสียงฮารุ
security_audit/
├── config.py                # การตั้งค่า (ScanConfig)
├── models.py                # Finding, Endpoint, TargetResult, การให้คะแนน
├── http_client.py           # HTTP session แบบสุภาพ (rate-limit)
├── llm.py                   # OpenAI client (SDK v1+) + JSON parsing
├── crawler.py               # ฟีเจอร์ 3: crawl + attack surface
├── fingerprint.py           # ตรวจ tech stack
├── cve.py                   # ฟีเจอร์ 4: NVD + EPSS correlation
├── agent.py                 # ฟีเจอร์ 1 + 5: ReAct pentest + PoC validation
├── browser.py               # ฟีเจอร์ 2: Playwright DOM-XSS/SPA (optional)
├── history.py               # ฟีเจอร์ 6: SQLite time-series + regression
├── insights.py              # บทสรุปผู้บริหารสองภาษา
├── report_html.py           # ★ รายงาน HTML สองภาษา + ธีม
├── assistant.py             # 🌸 ฮารุ: STT + intent + สั่งงานด้วยเสียง
├── core.py                  # ตัวประสานงาน (orchestrator)
└── scanners/                # headers / ssl_tls / cookies / info_disclosure / cors
report/
├── security_audit_report.html   # รายงานล่าสุด
└── history.sqlite3              # ฐานข้อมูลประวัติการสแกน
```

---

## 🧠 หมายเหตุการออกแบบ

- **Graceful degradation** — ทุกส่วนที่พึ่งเครือข่าย/บริการภายนอก (LLM, NVD, EPSS,
  Playwright) จะข้ามอย่างปลอดภัยเมื่อใช้ไม่ได้ โดยรายงานยังออกครบ
- **ลด false positive** — finding แบบ active จะถูกยืนยันซ้ำ ถ้าไม่ผ่านจะถูกกรองออกหรือติดป้าย *false positive*
- **CVE อิงเวอร์ชันจริง** — จับคู่ผ่าน CPE version range ของ NVD ไม่ใช่แค่ keyword จึงแม่นกับไลบรารีที่รู้เวอร์ชัน (เช่น jQuery, Bootstrap)
- **การให้คะแนน** — เริ่มที่ 100 แล้วหัก Critical −20, High −10, Medium −5, Low −2

---

## ⚠️ ข้อจำกัด

- ไม่ทดแทนเครื่องมือมืออาชีพ (Burp Suite, OWASP ZAP) — เป็นเลเยอร์ recon/triage อัตโนมัติ
- ยังไม่รองรับส่วนที่ต้อง authentication (login area)
- DOM-XSS/SPA ต้องติดตั้ง Playwright เพิ่ม
- ผลเป็น point-in-time ควรสแกนซ้ำหลังการเปลี่ยนแปลง

---

## ⚖️ ข้อปฏิเสธความรับผิด

เครื่องมือนี้จัดทำขึ้นเพื่อการศึกษาและการทดสอบความปลอดภัยที่ได้รับอนุญาตเท่านั้น

- ✅ **ใช้ได้**: ทดสอบระบบที่คุณเป็นเจ้าของหรือได้รับอนุญาตอย่างชัดเจน
- ❌ **ห้ามใช้**: โจมตีหรือทดสอบระบบโดยไม่ได้รับอนุญาต
- ⚠️ ผู้พัฒนาไม่รับผิดชอบความเสียหายจากการใช้งานที่ไม่เหมาะสม

**กฎหมายที่เกี่ยวข้อง:** พ.ร.บ. ว่าด้วยการกระทำผิดเกี่ยวกับคอมพิวเตอร์ พ.ศ. 2560 (ไทย),
Computer Fraud and Abuse Act (สหรัฐฯ), Computer Misuse Act (UK)

---

## 🗺️ Roadmap ที่ทำเสร็จใน v0.2

- [x] Database สำหรับเก็บประวัติการสแกน (SQLite)
- [x] เปรียบเทียบผลการสแกนข้ามเวลา + ตรวจ regression
- [x] พร้อมสำหรับ integrate เข้า CI/CD (regression signal)
- [x] CLI arguments
- [x] รายงาน HTML (แทน PDF) สองภาษา + ธีมมืด/สว่าง

### ต่อไปได้อีก
- [ ] รองรับ Authentication (Basic / Token / OAuth) เพื่อสแกนหลัง login
- [ ] Export JSON/SARIF สำหรับป้อนเข้าเครื่องมืออื่น
- [ ] GitHub Action สำเร็จรูปสำหรับ gate PR ด้วยคะแนนความปลอดภัย

---

## ผู้พัฒนา

Narongpol Chunu · รหัส 6704101320 · หนึ่งในกรรมการบริษัท Action.in.th (https://action.in.th)

Made with ❤️ — ตรวจสอบอย่างมีจริยธรรม (ethical security testing)
