# 🛡️ AI-SecurityAudit — วิธีใช้งาน + เทคนิค + เทคโนโลยี

> คู่มือฉบับนี้เรียบเรียงสำหรับทำ **สไลด์พรีเซนต์** — แต่ละหัวข้อคือ 1 สไลด์ได้เลย
> โปรเจกต์: สแกนเนอร์ความปลอดภัยเว็บที่ขับเคลื่อนด้วย AI (Agentic Pentest)
> ผู้พัฒนา: **Narongpol Chunu** (6704101320) · Computer Science · Action.in.th

---

## 📌 สไลด์ 1 — โปรเจกต์นี้คืออะไร (Elevator Pitch)

เครื่องมือสแกนความปลอดภัยเว็บที่ **"คิดเองได้"** — ไม่ได้ยิง payload ตาม list ตายตัวเหมือน
สแกนเนอร์ทั่วไป แต่ปล่อยให้ AI ทำตัวเป็นนักเจาะระบบ:

- อ่านผลตอบกลับทีละครั้ง แล้ว **ตัดสินใจเองว่าจะลองอะไรต่อ** (ReAct loop)
- เจอของน่าสงสัย → **พิสูจน์ซ้ำด้วย PoC** ก่อนสรุป (ตัด false positive)
- ออกมาเป็น **รายงาน HTML สองภาษา (ไทย/อังกฤษ)** สลับธีมมืด-สว่างได้
- พิเศษ: **สั่งงานด้วยเสียงภาษาไทย** ผ่านผู้ช่วยชื่อ "ฮารุ"

> ⚠️ ใช้กับเว็บที่คุณเป็นเจ้าของหรือได้รับอนุญาตเท่านั้น — เครื่องมือนี้ยิงของจริง

---

## 📌 สไลด์ 2 — ปัญหาที่มันแก้ (Why)

| สแกนเนอร์ทั่วไป | AI-SecurityAudit |
|---|---|
| ยิง payload ชุดเดิมทุกเว็บ (checklist) | ปรับกลยุทธ์ตามบริบทที่เว็บตอบกลับ |
| false positive เยอะ | ยืนยันด้วย PoC จริง ก่อนเข้ารายงาน |
| ค้น CVE ด้วยคำ (พลาดบ่อย) | เทียบ CPE version range + คะแนน EPSS |
| จับได้แค่ reflected XSS ใน HTML ดิบ | จับ DOM-XSS ด้วยเบราว์เซอร์จริง |
| ต้องใส่ URL ทีละหน้า | auto-crawl + อ่าน JS หา endpoint ที่ซ่อน |
| แนะนำลอย ๆ | แนบ **โค้ดแก้จริง** ก็อปวางได้เลย |

---

## 📌 สไลด์ 3 — ติดตั้ง & เริ่มใช้ใน 1 นาที

```bash
git clone https://github.com/MeowHito/AI-SecurityAudit.git
cd AI-SecurityAudit

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# ใส่ API key ถ้าอยากได้ฟีเจอร์ AI (ไม่ใส่ก็ใช้ได้ มี fallback)
cp .env.example .env          # แล้วแก้ OPENAI_API_KEY ในไฟล์

echo "https://เว็บของคุณ.com" > targets.txt
python audit.py
```

เสร็จแล้วเปิด **`report/security_audit_report.html`** ด้วยเบราว์เซอร์

> 💡 **ไม่มี API key ก็ใช้ได้** — ทุกส่วนที่พึ่ง OpenAI/NVD/Playwright ออกแบบให้
> สลับไปใช้ตรรกะ deterministic แทน รายงานยังออกครบทุกครั้ง

---

## 📌 สไลด์ 4 — คำสั่งที่ใช้บ่อย

```bash
python audit.py                        # สแกนทุกเว็บใน targets.txt (ไปป์ไลน์เต็ม)
python audit.py -t https://site.com    # สแกนเว็บเดียว
python audit.py --browser              # เปิดโหมด DOM-XSS ด้วยเบราว์เซอร์จริง
python audit.py --no-agent --no-cve    # โหมดเร็ว เช็คแค่ config
python audit.py --workers 4            # สแกนหลายเป้าหมายพร้อมกัน
python audit.py --sarif out.sarif      # ส่งออก SARIF เข้า CI / code scanning
```

**ล็อกอินก่อนสแกน (Authenticated):**
```bash
python audit.py --login-url https://site/login \
                --login-data user=admin --login-data pass=secret
```

**เปิด OOB จับช่องโหว่แบบ blind:**
```bash
python audit.py --oob --oob-host 203.0.113.5
```

---

## 📌 สไลด์ 5 — ตาราง Flag ทั้งหมด

| Flag | ทำอะไร |
|------|--------|
| `-t URL` | ระบุเป้าหมายตรง ๆ (ใส่ซ้ำได้) |
| `-f FILE` | อ่านเป้าหมายจากไฟล์ (ค่าเริ่มต้น `targets.txt`) |
| `-o PATH` | กำหนดที่อยู่ไฟล์รายงาน HTML |
| `--browser` | เปิด DOM-XSS ด้วย Playwright |
| `--no-agent` / `--no-cve` | ปิดเอเจนต์ / ปิดการเทียบ CVE ให้เร็วขึ้น |
| `--no-validate` | ปิดการยืนยัน PoC |
| `--no-crawl` / `--no-history` | ปิดการไต่เว็บ / ปิดการเก็บประวัติ |
| `--max-pages N` / `--workers N` | จำกัดหน้า crawl / สแกนขนาน N เป้าหมาย |
| `--json PATH` / `--sarif PATH` | ส่งออก JSON / SARIF 2.1.0 |
| `--auth-cookie k=v` / `--auth-header "H: v"` / `--auth-bearer TOKEN` | ส่ง session ไปด้วย |
| `--login-url` / `--login-data f=v` / `--login-success TEXT` | ล็อกอินผ่านฟอร์มอัตโนมัติ |
| `--max-rps N` / `--max-requests N` | คุมความเร็ว / จำกัดจำนวน request |
| `--scope HOST` / `--no-scope` | เพิ่มโดเมนในขอบเขต / ปิด scope guard |
| `--oob` / `--oob-host` / `--oob-port` | เปิด OOB collaborator จับช่องโหว่แบบ blind |

---

## 📌 สไลด์ 6 — 🌸 ฮารุ (Haru): สั่งงานด้วยเสียง

รันแล้วพูดสั่งได้เลย เรียก **"ฮารุ"** นำหน้าแล้วสั่งต่อ:

```bash
brew install portaudio                    # macOS (สำหรับไมโครโฟน)
pip install SpeechRecognition PyAudio
python haru.py                            # โหมดเสียง — พูดได้เลย
python haru.py --text                     # โหมดพิมพ์ (ยังไม่มีไมค์)
python haru.py --once "ฮารุ รันเทสให้หน่อย" # สั่งครั้งเดียวแล้วจบ
```

| พูดว่า | ฮารุทำอะไร |
|--------|-----------|
| *"ฮารุ รันเทสให้หน่อย"* | เริ่มสแกนเว็บใน `targets.txt` |
| *"ฮารุ เปิดรายงาน"* | เปิดรายงานล่าสุดในเบราว์เซอร์ |
| *"ฮารุ คะแนนล่าสุด"* | บอกคะแนนความปลอดภัยครั้งล่าสุด |
| *"ฮารุ เพิ่มเป้าหมาย example.com"* | เพิ่มเว็บลงคิวสแกน |
| *"ฮารุ เปิด microsoft edge"* | เปิดแอปอะไรก็ได้ที่ติดตั้งไว้ |
| *"ฮารุ หยุด"* | ปิดฮารุ |

> ถอดเสียงด้วย OpenAI Whisper (หรือ Google STT ฟรีถ้าไม่มี key) · เข้าใจภาษาพูดด้วย AI ·
> ตอบกลับเป็นเสียงไทย · เบื้องหลังรันได้เฉพาะคำสั่งที่ปลอดภัย ไม่รัน shell มั่ว ๆ

---

## 📌 สไลด์ 7 — 🔬 เทคนิคเด่น #1: Agentic Pentest (ReAct)

**แนวคิด:** เอเจนต์ทำงานเป็นลูป **Reason → Act → Observe** เหมือนนักเจาะระบบตัวจริง

1. **Act** — ยิง payload หนึ่งครั้ง
2. **Observe** — ดูว่าเว็บตอบอะไร (สะท้อน input ไหม? error แปลก ๆ ไหม? ความยาว response เปลี่ยนไหม?)
3. **Reason** — LLM คิดต่อว่ารอบถัดไปควรลองอะไรถึงจะยืนยันช่องโหว่ได้
4. วนซ้ำจนมั่นใจ

- Deterministic seed คลุม 3 สเต็ปแรก, สเต็ปเกินจากนั้นให้ LLM นำทาง (`agent_max_steps=4`)
- ฟัซทุกช่องรับ input: **GET query · POST form · JSON body ของ API**

---

## 📌 สไลด์ 8 — 🔬 เทคนิคเด่น #2: PoC Validation (ตัด False Positive)

จุดอ่อนที่สุดของสแกนเนอร์อัตโนมัติคือ **false positive**

- พอเจอสิ่งน่าสงสัย → ส่งให้เอเจนต์อีกตัวสร้าง **proof-of-concept** ยิงซ้ำด้วย **marker เฉพาะ**
- พิสูจน์ได้จริง → ติดป้าย **"ยืนยันแล้ว (Confirmed)"**
- ไม่ผ่าน → โยนทิ้ง หรือติดป้าย **"อาจเป็นผลบวกลวง"**

**ตัวอย่างการยืนยันแต่ละคลาส:**
- **SSTI** → ฉีดนิพจน์คณิต `{{1024*977}}` ถ้าได้ผลคูณจริงกลับมา = โดน แล้วยืนยันซ้ำด้วยชุดที่ 2
- **Command Injection** → แบบ time-based วัดว่า `sleep` หน่วง response จริงไหม เทียบ baseline
- **Path Traversal / LFI** → ยืนยันเมื่ออ่าน `/etc/passwd` กลับมาได้จริง
- **XXE** → POST XML ที่ชี้ `file:///etc/passwd` ถ้าเซิร์ฟเวอร์อ่านไฟล์กลับมา = โดน

---

## 📌 สไลด์ 9 — 🔬 เทคนิคเด่น #3: CVE Correlation แม่นระดับเวอร์ชัน

1. **Fingerprint** เว็บว่าใช้อะไร (nginx, jQuery, Bootstrap, PHP …)
2. เทียบกับฐานข้อมูล **NVD** ผ่าน **CPE version range จริง** (ไม่ใช่ค้นด้วยคำที่พลาดบ่อย)
3. ดึงคะแนน **EPSS** มาคำนวณว่าช่องโหว่ไหนมีโอกาสถูกโจมตีจริงมากที่สุด

**ผลลัพธ์ที่ได้ (แทนที่จะบอกลอย ๆ ว่า "อาจมีช่องโหว่"):**

> *"เว็บนี้ใช้ jQuery 1.7.1 ซึ่งโดน CVE-2020-11023 คะแนน EPSS 0.84 → ควรรีบอัปเดต"*

---

## 📌 สไลด์ 10 — 🔬 เทคนิคเด่น #4: ครอบคลุมช่องโหว่กว้าง

**Injection classes ที่เอเจนต์ยิง + ยืนยันด้วย PoC:**

| คลาส | วิธีจับ |
|------|--------|
| XSS / SQLi | reflected + agentic probing |
| **DOM-XSS** | Playwright เปิด Chromium จริง ดักจับ `alert()` ที่ทำงานจริง (รองรับ SPA) |
| **Open Redirect / SSRF** | เดาพารามิเตอร์ที่รับ URL แล้วส่งไป canary host |
| **Path Traversal / LFI** | อ่านไฟล์ระบบกลับมาได้จริง |
| **OS Command Injection** | time-based (false positive ต่ำ) |
| **SSTI** | ฉีดนิพจน์คณิตต่าง engine (Jinja2/`${...}`/ERB) |
| **XXE** | external entity → `file:///etc/passwd` |
| **IDOR** | สลับ object id ตัวเลข (Medium — ระบุว่าต้องยืนยันด้วยมือ) |

**คลาสเพิ่มเติม:** Host Header Injection · Subdomain Takeover · JWT Security (`alg:none`, weak HMAC secret crack, token หมดอายุ)

**Config scanners:** Security Headers · SSL/TLS · Cookies · CORS · `.well-known` · Info Disclosure

---

## 📌 สไลด์ 11 — 🔬 เทคนิคเด่น #5: OOB Collaborator (Blind Detection)

จับช่องโหว่ที่ **ไม่สะท้อนอะไรใน response เลย** — คลาสที่สแกนเนอร์ in-band ล้วนพลาด

```bash
python audit.py --oob --oob-host 203.0.113.5
```

1. เปิด **listener ในตัว** (`--oob`)
2. ฝัง **URL callback** ลงใน payload
3. ถ้าเซิร์ฟเวอร์เป้าหมาย **ยิงกลับมาหาเรา** = ยืนยันช่องโหว่

จับได้: **Blind SSRF · Blind XXE · Blind RCE**

---

## 📌 สไลด์ 12 — 🔬 เทคนิคเด่น #6: Authenticated Scanning

ช่องโหว่จริงมักซ่อนอยู่ **หลังหน้าล็อกอิน** — เครื่องมือนี้สแกนหลัง auth ได้:

- ใส่ **cookie / header / bearer token** ตรง ๆ, หรือ
- ให้มัน **ล็อกอินผ่านฟอร์มเอง** (POST user/pass แล้วเก็บ session)
- จากนั้น **ทุกการเช็ก** (headers, crawler, agent, IDOR) วิ่งหลัง auth
- ใส่ **บัญชีที่สอง** ได้ เพื่อยืนยัน IDOR ข้ามผู้ใช้ (cross-account)

---

## 📌 สไลด์ 13 — 🔬 เทคนิคเด่น #7: Safety Guards (ยิงไม่หลุดขอบเขต)

ป้องกันการเผลอสแกนเว็บที่ไม่ได้รับอนุญาต:

- **Rate-limit** (`--max-rps`) — คุมความเร็ว request
- **Request budget** (`--max-requests`) — จำกัดจำนวน request รวม
- **Scope Guard** — allowlist โดเมน ถ้า payload/redirect ทำให้ต้องยิงออกนอกขอบเขต → **client บล็อกให้**
- **Politeness delay** — เว้นจังหวะระหว่าง request ไปโฮสต์เดียวกัน

---

## 📌 สไลด์ 14 — 🔬 เทคนิคเด่น #8: Remediation-as-Code

แต่ละ finding แนบ **snippet แก้จริง** ก็อปวางได้เลย ไม่ใช่แค่ประโยคแนะนำ:

- nginx config · parameterized query · defusedxml · CSP header ฯลฯ
- มีไลบรารีคำแก้แบบ **deterministic** (ใช้ได้แม้ไม่มี API key)
- ให้ LLM **ปรับแต่งต่อ** ตามบริบทได้

---

## 📌 สไลด์ 15 — 🔬 เทคนิคเด่น #9: มาตรฐาน + CI/CD Integration

- **แมปทุก finding เข้า CWE + OWASP Top 10 (2021)** อัตโนมัติ → พูดภาษาเดียวกับทีม audit/compliance
- **ส่งออก SARIF 2.1.0** → GitHub Code Scanning / GitLab อ่านตรง ๆ, ช่องโหว่โผล่เป็น annotation บน PR
- **ส่งออก JSON** (machine-readable)
- **สแกนขนาน** หลายเป้าหมายด้วย `--workers`
- มี **unit test (pytest) + GitHub Actions CI** คุมคุณภาพ

---

## 📌 สไลด์ 16 — 🔬 เทคนิคเด่น #10: History & Regression Tracking

- เก็บผลทุกครั้งลง **SQLite** (`report/history.sqlite3`)
- วาด **กราฟคะแนนความปลอดภัยตามเวลา**
- deploy ใหม่แล้วคะแนนตก / ช่องโหว่โผล่เพิ่ม → **เตือนทันที (regression)**
- เสียบใน CI/CD กันโค้ดที่ทำให้ความปลอดภัยแย่ลงหลุดขึ้น production

---

## 📌 สไลด์ 17 — 🗺️ Auto-Crawl + รายงาน HTML

**Auto-Crawl + Attack Surface Mapping:**
- ใส่แค่หน้าแรก มันไต่ทั้งเว็บเอง เก็บ endpoint / พารามิเตอร์ / ฟอร์ม
- อ่าน **JavaScript** หา endpoint ที่ซ่อนใน `fetch()` / `axios` (รองรับ SPA)

**รายงาน HTML สองภาษา:**
- ไฟล์ **HTML ไฟล์เดียวจบ** (ฝัง CSS/JS ครบ เปิดที่ไหนก็ได้)
- สลับ **ภาษาไทย/อังกฤษ/สองภาษา** และ **ธีมมืด/สว่าง** ได้ทันที
- มี gauge คะแนน · แถบระดับความรุนแรง · ตาราง CVE · กราฟแนวโน้ม — ครบในหน้าเดียว

---

## 📌 สไลด์ 18 — 🧰 เทคโนโลยีที่ใช้ (Tech Stack)

| หมวด | เทคโนโลยี |
|------|-----------|
| ภาษา | **Python 3.10+** (ล้วน, ไม่มี framework หนัก) |
| AI / LLM | **OpenAI API** (`gpt-4o-mini` ค่าเริ่มต้น) — agent + สรุปสองภาษา |
| Speech-to-Text | **OpenAI Whisper** / Google STT (fallback ฟรี) |
| Text-to-Speech | macOS `say` / `pyttsx3` |
| HTTP | **requests** + HTTP client เขียนเอง (rate-limit, scope guard) |
| Headless Browser | **Playwright** (Chromium) — DOM-XSS / SPA |
| CVE Data | **NVD API** (CPE) + **EPSS** |
| จัดเก็บ | **SQLite** (ประวัติ + regression) |
| รายงาน | **HTML/CSS/JS** ฝังในไฟล์เดียว (self-contained) |
| Output มาตรฐาน | **SARIF 2.1.0** + JSON |
| Voice input | **SpeechRecognition + PyAudio** |
| Testing / CI | **pytest** + **GitHub Actions** |
| Config | **python-dotenv** (`.env`) |

> **หลักการออกแบบ:** ทุกส่วนที่พึ่งบริการภายนอก (OpenAI, NVD, EPSS, Playwright) ทำงานต่อได้
> แม้ตัวนั้นใช้ไม่ได้ — ไม่มี key ก็สลับไปใช้ตรรกะ deterministic แทน (Graceful Degradation)

---

## 📌 สไลด์ 19 — 🏗️ สถาปัตยกรรม (โครงสร้างโมดูล)

```
audit.py            สแกน (CLI entrypoint)
haru.py             ผู้ช่วยเสียงฮารุ
security_audit/
├── core.py         ตัวคุมไปป์ไลน์ (Auditor)
├── agent.py        เอเจนต์ ReAct + ยืนยัน PoC (GET/POST/JSON, 8 คลาส + OOB)
├── injection.py    ตัวตรวจ SSRF/redirect · traversal · cmdi · SSTI · XXE · IDOR
├── auth.py         สแกนแบบล็อกอิน (cookie/header/bearer/form-login)
├── oob.py          OOB collaborator จับ blind SSRF/XXE/RCE
├── http_client.py  HTTP client + rate-limit + scope guard + request budget
├── crawler.py      ไต่เว็บ + ทำแผนผัง attack surface
├── fingerprint.py  ตรวจ tech stack
├── cve.py          เทียบ CVE ผ่าน NVD + EPSS
├── taxonomy.py     แมปเข้ากับ CWE + OWASP Top 10 (2021)
├── remediation.py  คำแก้เป็นโค้ด/config ต่อ finding (+ LLM เสริม)
├── browser.py      DOM-XSS ด้วย Playwright
├── export.py       ส่งออก JSON + SARIF 2.1.0
├── history.py      เก็บประวัติ + จับ regression (SQLite)
├── report_html.py  รายงาน HTML สองภาษา + ธีม + snippet คำแก้
├── llm.py          ตัวห่อ OpenAI (มี fallback)
├── assistant.py    สมองของฮารุ (เสียง + เข้าใจคำสั่ง)
├── models.py       โครงสร้างข้อมูล (Finding ฯลฯ)
├── config.py       ScanConfig (ค่าตั้งทั้งหมด)
└── scanners/       headers · SSL · cookies · CORS · well-known ·
                    host-header · subdomain-takeover · JWT · info-disclosure
tests/              ชุด unit test (pytest) — รันผ่าน GitHub Actions CI
```

---

## 📌 สไลด์ 20 — 🔄 Flow การทำงาน (Pipeline)

```
targets.txt / -t URL
        │
        ▼
[1] เตรียม session  ── คำนวณ scope · ล็อกอิน · เปิด OOB listener
        │
        ▼
[2] Config scanners ── headers · SSL/TLS · cookies · CORS · JWT · ...
        │
        ▼
[3] Crawl          ── ไต่เว็บ + อ่าน JS → แผนผัง attack surface
        │
        ▼
[4] Fingerprint    ── ตรวจ tech stack
        │
        ▼
[5] CVE Correlate  ── NVD (CPE range) + EPSS
        │
        ▼
[6] Agentic Pentest── ReAct loop ยิง 8 คลาส (GET/POST/JSON) + OOB blind
        │
        ▼
[7] PoC Validation ── ยืนยันซ้ำ ตัด false positive
        │
        ▼
[8] Taxonomy       ── แมป CWE + OWASP · คำนวณ Security Score
        │
        ▼
[9] Output         ── HTML สองภาษา + JSON + SARIF + บันทึกประวัติ (SQLite)
```

---

## 📌 สไลด์ 21 — ตัวอย่างผลรันจริง

```
🔍 https://map.action.in.th/
  ⚡ Security Headers ...
  🕸️  Crawling / mapping attack surface ...
     found 11 endpoint(s)
  🧬 Tech: nginx/1.24.0
  📚 Correlating CVEs (NVD + EPSS) ...
  🤖 Agentic pentest (LLM-guided) ...
     0 finding(s) kept, 0 false positive(s) filtered

  Security Score : 64/100  (High Risk)
  Total findings : 8
  Report         : report/security_audit_report.html
```

> เปิดไฟล์ตัวอย่างเต็ม ๆ ที่ `report/example_report.html`

---

## 📌 สไลด์ 22 — 🚀 Deploy & รันอัตโนมัติ

- **แค่ส่งงาน / แจกให้คนใช้** → เป็น repo ให้ clone พอ ไม่ต้องมีเซิร์ฟเวอร์
- **อยากได้ IP คงที่ / สแกนอัตโนมัติ** → AWS EC2 t3.micro (Free Tier)
- ตั้ง **cron** สแกนทุกวัน แล้วเก็บรายงานตามวันที่ + สะสมประวัติใน SQLite อัตโนมัติ

```cron
0 2 * * * cd /home/ubuntu/MIS && .venv/bin/python audit.py \
  -o report/report-$(date +\%F).html >> cron.log 2>&1
```

> 🔐 รายงานมีข้อมูลอ่อนไหว — **อย่าเปิดพอร์ตเว็บสู่สาธารณะ** ใช้ `scp` / SSH tunnel ดึงไฟล์
> รายละเอียดเต็มดูที่ [`deployment.md`](deployment.md)

---

## 📌 สไลด์ 23 — สรุปจุดขาย (Key Selling Points)

1. 🤖 **AI คิดเอง** — Agentic ReAct pentest ไม่ใช่ checklist
2. ✅ **รายงานสะอาด** — PoC validation ตัด false positive
3. 🔎 **CVE แม่นระดับเวอร์ชัน** — CPE range + EPSS
4. 💥 **ครอบคลุมกว้าง** — 8+ injection classes + config + blind (OOB)
5. 🔐 **สแกนหลังล็อกอินได้** — เจอช่องโหว่จริงที่ซ่อนอยู่
6. 🛡️ **ปลอดภัย** — rate-limit + scope guard กันยิงหลุด
7. 🩹 **แก้ได้ทันที** — remediation เป็นโค้ดจริง
8. 🔌 **เข้า CI/CD ได้** — SARIF + CWE/OWASP + regression tracking
9. 🌸 **สั่งด้วยเสียงไทย** — ผู้ช่วยฮารุ
10. 🧩 **ทนทาน** — ไม่มี API key ก็ยังทำงานครบ (graceful degradation)

---

## ⚖️ ข้อกำหนดการใช้งาน

เครื่องมือนี้มีไว้เพื่อการทดสอบความปลอดภัยที่ **ได้รับอนุญาต** และเพื่อการศึกษาเท่านั้น
สแกนได้เฉพาะระบบที่คุณเป็นเจ้าของหรือมีอนุญาตเป็นลายลักษณ์อักษร
การนำไปโจมตีระบบผู้อื่นผิดทั้งกฎหมาย (พ.ร.บ. คอมพิวเตอร์ พ.ศ. 2560) และจริยธรรม
