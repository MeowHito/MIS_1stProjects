# AI-SecurityAudit 🛡️

สแกนเนอร์ความปลอดภัยเว็บที่ "คิดเองได้" ไม่ได้ยิง payload ตาม list ตายตัวเหมือนเครื่องมือทั่วไป แต่ปล่อยให้ AI ทำตัวเป็นนักเจาะระบบ คอยอ่านผลตอบกลับทีละครั้งแล้วตัดสินใจเองว่าจะลองอะไรต่อ เจอของน่าสงสัยก็ขุดลึกลงไปอีก พอเจอช่องโหว่แล้วยังไม่รีบสรุป มันจะลองพิสูจน์ซ้ำก่อนว่าเป็นของจริงหรือแค่สัญญาณหลอก

สุดท้ายได้ออกมาเป็นรายงาน HTML สองภาษา (ไทย/อังกฤษ) สลับธีมมืด-สว่างได้ อ่านสบายตา และที่พิเศษกว่านั้น — **สั่งงานทั้งหมดด้วยเสียงภาษาไทยได้** ผ่านผู้ช่วยชื่อ "ฮารุ"

> ⚠️ ใช้กับเว็บที่คุณเป็นเจ้าของหรือได้รับอนุญาตเท่านั้นนะครับ เครื่องมือนี้ยิงของจริง ไม่ใช่จำลอง

---

## ทำไมมันถึงไม่เหมือนสแกนเนอร์ทั่วไป

สแกนเนอร์ฟรีส่วนใหญ่ทำงานแบบ checklist คือมี payload อยู่ในไฟล์ ยิงทีละอัน เจอ pattern ตรงก็บอกว่าเจอช่องโหว่ ปัญหาคือมัน "โง่" ตรงที่ไม่เข้าใจบริบท ยิงเหมือนเดิมทุกเว็บ และแจ้ง false positive เยอะมาก

โปรเจกต์นี้แก้ปัญหาเหล่านั้นด้วยแนวคิดที่ใหม่กว่า:

### 🤖 Agentic Pentest — เอเจนต์ที่ปรับกลยุทธ์เองแบบ ReAct
แทนที่จะยิง payload ชุดเดิม เอเจนต์จะดูว่าเว็บตอบอะไรกลับมา (สะท้อน input ไหม? มี error แปลก ๆ ไหม? ความยาว response เปลี่ยนไหม?) แล้ว "คิดต่อ" ว่ารอบถัดไปควรลองอะไรถึงจะยืนยันช่องโหว่ได้ เหมือนมีนักเจาะระบบตัวจริงนั่งลองทีละสเต็ป ไม่ใช่หุ่นยนต์ยิงมั่ว

### ✅ PoC Validation — ตัดข่าวลวงทิ้งก่อนเข้ารายงาน
จุดอ่อนที่สุดของสแกนเนอร์อัตโนมัติคือ false positive พอเจอสิ่งที่น่าสงสัย ระบบจะส่งให้เอเจนต์อีกตัวลองสร้าง proof-of-concept ยิงซ้ำด้วย marker เฉพาะ ถ้าพิสูจน์ได้จริงถึงติดป้าย "ยืนยันแล้ว" ถ้าไม่ผ่านก็โยนทิ้งหรือติดป้าย "อาจเป็นผลบวกลวง" รายงานเลยสะอาด เชื่อถือได้

### 🔎 CVE Correlation ที่แม่นระดับเวอร์ชัน
ตรวจ fingerprint ว่าเว็บใช้อะไร (nginx, jQuery, Bootstrap, PHP ฯลฯ) แล้วเทียบกับฐานข้อมูล NVD ผ่าน **CPE version range จริง** ไม่ใช่แค่ค้นด้วยคำ (ซึ่งพลาดบ่อย) จากนั้นดึงคะแนน **EPSS** มาคำนวณว่าช่องโหว่ไหนมีโอกาสถูกโจมตีจริงมากที่สุด รายงานเลยไม่ได้บอกแค่ "อาจมีช่องโหว่" แต่บอกได้ว่า *"เว็บนี้ใช้ jQuery 1.7.1 ซึ่งโดน CVE-2020-11023 คะแนน EPSS 0.84 ควรรีบอัปเดต"*

### 🕸️ Auto-Crawl + Attack Surface Mapping
ไม่ต้องพิมพ์ URL ทีละหน้า ใส่แค่หน้าแรก มันจะไต่ทั้งเว็บเอง เก็บ endpoint / พารามิเตอร์ / ฟอร์ม แถมอ่าน JavaScript หา endpoint ที่ซ่อนอยู่ใน `fetch()` / `axios` แบบที่การ crawl HTML ธรรมดามองไม่เห็น (รองรับเว็บ SPA)

### 🌐 DOM-XSS ด้วยเบราว์เซอร์จริง
สแกนเนอร์ทั่วไปเช็คแค่ว่า payload สะท้อนกลับมาใน HTML ดิบ ซึ่งจับ XSS ที่เกิดจาก JavaScript ไม่ได้ โหมดนี้ใช้ Playwright เปิด Chromium จริง รัน JS จริง แล้วดักจับ `alert()` ที่ *ทำงานจริง* — คือ DOM-based XSS ของแท้ ไม่ใช่แค่เดา

### 💥 ครอบคลุมช่องโหว่ฝั่ง Injection กว้างขึ้น
นอกจาก XSS/SQLi เอเจนต์ยังลองยิงและ *ยืนยันด้วย PoC* อีกหลายคลาสที่สแกนเนอร์ config-only มองไม่เห็น:
- **Open Redirect / SSRF** — เดาพารามิเตอร์ที่รับ URL แล้วลองส่งไป canary host
- **Path Traversal / LFI** — ยืนยันเมื่ออ่านไฟล์ระบบอย่าง `/etc/passwd` กลับมาได้จริง
- **OS Command Injection** — แบบ time-based (วัดว่า `sleep` ที่ฉีดหน่วง response จริงไหม เทียบ baseline — false positive ต่ำ)
- **Server-Side Template Injection (SSTI)** — ฉีดนิพจน์คณิตศาสตร์ต่าง engine (`{{1024*977}}`, `${...}`, ERB ฯลฯ) ถ้า template ประมวลผลออกมาเป็นผลคูณจริง = โดน แล้วยืนยันซ้ำด้วยนิพจน์ชุดที่สองกันผลบวกลวง
- **XML External Entity (XXE)** — POST XML ที่นิยาม external entity ชี้ `file:///etc/passwd` ถ้าเซิร์ฟเวอร์อ่านไฟล์กลับมา = โดน
- **IDOR** — จับพารามิเตอร์ที่เป็น object id ตัวเลข ลองสลับไปค่าใกล้เคียง ถ้าได้อ็อบเจกต์คนอื่นกลับมา จะติดธง (ระดับ Medium, ระบุชัดว่า *ต้องยืนยันด้วยมือ* เพราะ IDOR ต้องใช้บริบทสิทธิ์จริง)

### 🔐 สแกนแบบล็อกอินแล้ว (Authenticated Scanning)
ใส่ cookie / header / bearer token หรือให้มัน **ล็อกอินผ่านฟอร์มเอง** (POST user/pass แล้วเก็บ session) จากนั้นทุกการเช็ก—headers, crawler, agent, IDOR—จะวิ่งหลัง auth ซึ่งเป็นที่ที่ช่องโหว่จริงซ่อนอยู่ ใส่บัญชีที่สองได้เพื่อยืนยัน IDOR ข้ามผู้ใช้

### 🧪 ยิงได้ทั้ง GET / POST form / JSON body
เดิมยิงแค่ query string ตอนนี้ agent ฟัซทุกช่องรับ input: query, ฟอร์ม POST, และ **JSON body ของ API** ทุกคลาสช่องโหว่ (XSS/SQLi/SSTI/…) ครอบคลุมพื้นผิวจริงของเว็บสมัยใหม่

### 🛰️ จับช่องโหว่แบบ Blind ด้วย OOB Collaborator
เปิด listener ในตัว (`--oob`) แล้วฝัง URL callback ลง payload ถ้าเซิร์ฟเวอร์ยิงกลับมาหาเรา = ยืนยัน **blind SSRF / blind XXE / blind RCE** ที่ไม่สะท้อนอะไรใน response เลย—คลาสที่สแกนเนอร์ in-band ล้วนพลาด

### 🛡️ Rate-limit + Scope Guard กันยิงหลุดขอบเขต
คุมความเร็ว (`--max-rps`), จำกัดจำนวน request รวม, และ **allowlist โดเมน**—ถ้า payload/redirect ทำให้ต้องยิงออกนอกขอบเขตที่อนุญาต client จะบล็อกให้ กันเผลอสแกนเว็บที่ไม่ได้รับอนุญาต

### 🩹 Remediation เป็นโค้ดจริง ก็อปวางแก้ได้เลย
แต่ละ finding แนบ **snippet แก้จริง**—nginx config, parameterized query, defusedxml, CSP header ฯลฯ—ไม่ใช่แค่ประโยคแนะนำลอย ๆ (มีไลบรารีคำแก้แบบ deterministic ใช้ได้แม้ไม่มี API key และให้ LLM ปรับแต่งต่อได้)

### 🆕 คลาสช่องโหว่เพิ่ม: Host Header / Subdomain Takeover / JWT
- **Host Header Injection** — ยิง `Host`/`X-Forwarded-Host` ปลอม ดูว่าสะท้อนเข้า URL จริงไหม (เปิดทาง password-reset / cache poisoning)
- **Subdomain Takeover** — จับลายนิ้วมือบริการที่ถูกทิ้ง (S3 NoSuchBucket, GitHub Pages, Heroku ฯลฯ)
- **JWT Security** — หา JWT ใน cookie/header/response แล้วเช็ก `alg:none`, secret HMAC อ่อน (crack ด้วย wordlist), token หมดอายุ, และข้อมูลอ่อนไหวใน payload

### 🏷️ แมปทุกช่องโหว่เข้ากับ CWE + OWASP Top 10
ทุก finding ติดป้าย **CWE** และหมวด **OWASP Top 10 (2021)** อัตโนมัติ รายงานเลยพูดภาษาเดียวกับทีม audit/compliance และเชื่อมต่อกับมาตรฐานสากลได้ทันที

### 🔌 ส่งออก SARIF / JSON เสียบเข้า CI/CD ได้เลย
นอกจากรายงาน HTML ยัง export เป็น **JSON** (machine-readable) และ **SARIF 2.1.0** ที่ GitHub Code Scanning / GitLab อ่านได้ตรง ๆ — ช่องโหว่จะโผล่เป็น annotation บน Pull Request อัตโนมัติ พร้อมสแกนขนานหลายเป้าหมายด้วย `--workers` และมี unit test + GitHub Actions CI คุมคุณภาพ

### 📈 ติดตามคะแนนความปลอดภัยข้ามเวลา + จับ Regression
เก็บผลทุกครั้งลง SQLite วาดกราฟคะแนนตามเวลา ถ้า deploy ใหม่แล้วคะแนนตกหรือมีช่องโหว่โผล่เพิ่ม มันเตือนให้ทันที เอาไปเสียบใน CI/CD เพื่อกันไม่ให้โค้ดที่ทำให้ความปลอดภัยแย่ลงหลุดขึ้น production ได้

### 📄 รายงาน HTML สองภาษา อ่านง่าย สลับธีมได้
ทิ้ง PDF แข็ง ๆ ไปเลย รายงานเป็นไฟล์ HTML ไฟล์เดียวจบ (ฝัง CSS/JS ครบ เปิดที่ไหนก็ได้) กดสลับภาษาไทย/อังกฤษ/สองภาษา และธีมมืด/สว่างได้ทันที ตัวอักษรใหญ่ มี gauge คะแนน แถบระดับความรุนแรง ตาราง CVE กราฟแนวโน้ม ครบในหน้าเดียว

---

## 🌸 ฮารุ (Haru) — สั่งงานด้วยเสียง

อันนี้ของเล่นชิ้นโปรด รันแล้วพูดสั่งได้เลย ไม่ต้องพิมพ์คำสั่ง เรียก "ฮารุ" นำหน้าแล้วสั่งต่อ:

- *"ฮารุ รันเทสให้หน่อย"* → เริ่มสแกนเว็บใน targets.txt
- *"ฮารุ เปิด microsoft edge"* → เปิดโปรแกรมให้ (เปิดแอปอะไรก็ได้ที่ติดตั้งไว้)
- *"ฮารุ เปิดรายงาน"* → เปิดรายงานล่าสุดในเบราว์เซอร์
- *"ฮารุ คะแนนล่าสุด"* → บอกคะแนนความปลอดภัยครั้งล่าสุด
- *"ฮารุ เพิ่มเป้าหมาย example.com"* → เพิ่มเว็บลงคิวสแกน

ฮารุถอดเสียงด้วย OpenAI Whisper (หรือ Google STT ฟรีถ้าไม่มี key) เข้าใจภาษาพูดธรรมชาติด้วย AI และพูดตอบกลับเป็นเสียงภาษาไทย เบื้องหลังมันทำได้เฉพาะคำสั่งที่ปลอดภัยเท่านั้น ไม่รันคำสั่ง shell มั่ว ๆ ตามที่ได้ยิน

---

## ตัวอย่างผลรันจริง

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

เปิดไฟล์ตัวอย่างเต็ม ๆ ที่โชว์ครบทุกฟีเจอร์ (CVE, DOM-XSS, กราฟแนวโน้ม) ได้ที่ `report/example_report.html`

---

## เริ่มใช้ใน 1 นาที

```bash
git clone https://github.com/MeowHito/AI-SecurityAudit.git
cd AI-SecurityAudit

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# ใส่ key ถ้าอยากได้ฟีเจอร์ AI (ไม่ใส่ก็ใช้ได้ ระบบมี fallback)
cp .env.example .env      # แก้ OPENAI_API_KEY ในไฟล์

echo "https://เว็บของคุณ.com" > targets.txt
python audit.py
```

เสร็จแล้วเปิด `report/security_audit_report.html` ด้วยเบราว์เซอร์ได้เลย

อยากสั่งด้วยเสียง? ติดตั้งเพิ่มนิดหน่อยแล้วรันฮารุ:
```bash
brew install portaudio            # macOS
pip install SpeechRecognition PyAudio
python haru.py                    # แล้วพูดได้เลย
python haru.py --text             # หรือโหมดพิมพ์ถ้ายังไม่มีไมค์
```

---

## คำสั่งที่ใช้บ่อย

```bash
python audit.py                        # สแกนทุกเว็บใน targets.txt
python audit.py -t https://site.com    # สแกนเว็บเดียว
python audit.py --browser              # เปิดโหมด DOM-XSS ด้วยเบราว์เซอร์จริง
python audit.py --no-agent --no-cve    # โหมดเร็ว เช็คแค่ config
python audit.py --workers 4            # สแกนหลายเป้าหมายพร้อมกัน
python audit.py --sarif out.sarif      # ส่งออก SARIF เข้า CI / code scanning
python audit.py --login-url https://site/login \
                --login-data user=admin --login-data pass=secret   # ล็อกอินก่อนสแกน
python audit.py --oob --oob-host 203.0.113.5   # เปิด OOB จับ blind SSRF/XXE/RCE
```

| Flag | ทำอะไร |
|------|--------|
| `-t URL` | ระบุเป้าหมายตรง ๆ (ใส่ซ้ำได้) |
| `--browser` | เปิด DOM-XSS ด้วย Playwright |
| `--no-agent` / `--no-cve` | ปิดเอเจนต์ / ปิดการเทียบ CVE ให้เร็วขึ้น |
| `--no-validate` | ปิดการยืนยัน PoC |
| `--max-pages N` / `--workers N` | จำกัดหน้า crawl / สแกนขนาน N เป้าหมาย |
| `--json PATH` / `--sarif PATH` | ส่งออก JSON / SARIF 2.1.0 (CI, code scanning) |
| `--auth-cookie k=v` / `--auth-header "H: v"` / `--auth-bearer TOKEN` | ส่ง session ไปด้วย |
| `--login-url` / `--login-data f=v` / `--login-success TEXT` | ล็อกอินผ่านฟอร์มอัตโนมัติ |
| `--max-rps N` / `--max-requests N` | คุมความเร็ว / จำกัดจำนวน request |
| `--scope HOST` / `--no-scope` | เพิ่มโดเมนในขอบเขต / ปิด scope guard |
| `--oob` / `--oob-host` / `--oob-port` | เปิด OOB collaborator จับช่องโหว่แบบ blind |

---

## เบื้องหลังเขียนด้วยอะไร

เขียนด้วย Python ล้วน โครงสร้างแยกเป็นโมดูลชัดเจน ทุกส่วนที่พึ่งบริการภายนอก (OpenAI, NVD, EPSS, Playwright) ออกแบบให้ทำงานต่อได้แม้ตัวนั้นใช้ไม่ได้ ถ้าไม่มี API key ก็สลับไปใช้ตรรกะแบบ deterministic แทน รายงานยังออกครบทุกครั้ง

```
audit.py            สแกน (CLI)
haru.py             ผู้ช่วยเสียงฮารุ
security_audit/
├── agent.py        เอเจนต์ ReAct + ยืนยัน PoC (GET/POST/JSON, 8 คลาส + OOB blind)
├── injection.py    ตัวตรวจจับ SSRF/redirect · traversal · cmdi · SSTI · XXE · IDOR
├── auth.py         สแกนแบบล็อกอิน (cookie/header/bearer/form-login)
├── oob.py          OOB collaborator จับ blind SSRF/XXE/RCE
├── http_client.py  HTTP client + rate-limit + scope guard + request budget
├── remediation.py  คำแก้เป็นโค้ด/config ต่อ finding (+ LLM เสริม)
├── crawler.py      ไต่เว็บ + ทำแผนผัง attack surface
├── cve.py          เทียบ CVE ผ่าน NVD + EPSS
├── taxonomy.py     แมปผลลัพธ์เข้ากับ CWE + OWASP Top 10 (2021)
├── export.py       ส่งออก JSON + SARIF 2.1.0 สำหรับ CI/CD
├── fingerprint.py  ตรวจ tech stack
├── browser.py      DOM-XSS ด้วย Playwright
├── history.py      เก็บประวัติ + จับ regression (SQLite)
├── report_html.py  รายงาน HTML สองภาษา + ธีม + snippet คำแก้
├── assistant.py    สมองของฮารุ (เสียง + เข้าใจคำสั่ง)
└── scanners/       headers/SSL/cookies/CORS/well-known/host-header/takeover/JWT
tests/              ชุด unit test (pytest) — รันผ่าน GitHub Actions CI
```

อยากดูรายละเอียดการเอาไปวางบน AWS EC2 หรือรันเป็น cron อ่านได้ที่ [`deployment.md`](deployment.md)

---

## 💬 สนใจโปรเจกต์นี้? คุยกันได้

โปรเจกต์นี้ผมพัฒนาเองตั้งแต่ต้น ถ้าคุณสนใจอยากเอาไปใช้ อยากให้ช่วยตรวจความปลอดภัยเว็บ อยากได้ฟีเจอร์เพิ่ม หรืออยากชวนไปร่วมงาน/ทำโปรเจกต์ ทักมาได้เลยครับ ยินดีคุยทุกเรื่อง

- 📧 **อีเมล:** Xoasitz@gmail.com
- 📱 **โทร:** 099-153-5426
- 💻 **GitHub:** [github.com/MeowHito/AI-SecurityAudit](https://github.com/MeowHito/AI-SecurityAudit)

---

## ผู้พัฒนา

**Narongpol Chunu** รหัส 6704101320 · Computer Science
นักพัฒนาระบบ (System Developer) บริษัท Action.in.th
(https://www.action.in.th/)

---

## ข้อกำหนดการใช้งาน

เครื่องมือนี้มีไว้เพื่อการทดสอบความปลอดภัยที่ได้รับอนุญาตและเพื่อการศึกษาเท่านั้น สแกนได้เฉพาะระบบที่คุณเป็นเจ้าของหรือมีอนุญาตเป็นลายลักษณ์อักษร การนำไปใช้โจมตีระบบผู้อื่นผิดทั้งกฎหมาย (พ.ร.บ. คอมพิวเตอร์ พ.ศ. 2560) และจริยธรรม ผู้ใช้รับผิดชอบการใช้งานเองทั้งหมด
