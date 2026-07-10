# 🚀 Deployment Guide — Agentic Web Security Audit

คู่มือนี้อธิบายวิธีนำโปรเจกต์ไปรันบน **AWS EC2** อย่างละเอียดตั้งแต่ต้น
พร้อมคำแนะนำตรง ๆ ว่าโปรเจกต์นี้ **ควรใช้ EC2 หรือแค่เป็น repo ให้ clone**

---

## 0) ควรใช้ EC2 ไหม? (อ่านก่อน)

โปรเจกต์นี้เป็น **เครื่องมือ CLI แบบรันเป็นครั้ง ๆ (batch tool)** — สั่ง `python audit.py`
มันสแกนแล้วออกไฟล์ HTML จากนั้น**จบการทำงาน** ไม่ใช่เว็บเซิร์ฟเวอร์ที่ต้องเปิดค้างตลอด
ดังนั้น:

| กรณีของคุณ | แนะนำ |
|-----------|-------|
| แค่อยากรันสแกนเองบนเครื่องตัวเอง / ให้เพื่อนเอาไปใช้ | **เป็น repo ให้ clone ก็พอ** ไม่ต้องมี EC2 (ง่ายและฟรีที่สุด) |
| อยากสแกนจาก **IP คงที่บนคลาวด์** (เช่นต้อง whitelist IP ที่ฝั่งเป้าหมาย) | ✅ EC2 คุ้ม |
| อยากตั้ง **สแกนอัตโนมัติตามเวลา** (cron) โดยไม่ต้องเปิดเครื่องตัวเองทิ้งไว้ | ✅ EC2 คุ้ม |
| สแกนนาน/หลายเป้าหมาย ไม่อยากให้แล็ปท็อปทำงานค้าง | ✅ EC2 คุ้ม |
| อยากรวมเข้า CI/CD หรือให้ทีมเข้าถึงรายงานภายใน | ✅ EC2 / คลาวด์คุ้ม |

**สรุป:** ถ้าเป้าหมายคือ "ส่งงาน + ให้คนอื่นเอาไปใช้" — **แค่ repo ก็พอ** ไม่จำเป็นต้อง EC2
แต่ถ้าอยากได้ IP คงที่หรือสแกนอัตโนมัติตามเวลา EC2 เป็นตัวเลือกที่ดีและถูก (ใช้ Free Tier ได้)

> ⚠️ **สำคัญ:** เครื่องมือนี้ **ไม่ต้องเปิดพอร์ตเว็บสู่สาธารณะ** รายงานเป็นไฟล์ที่มีข้อมูลอ่อนไหว
> อย่าเปิดให้เข้าถึงจากอินเทอร์เน็ต ให้ดึงไฟล์ผ่าน `scp` หรือ SSH tunnel เท่านั้น (ดูขั้นตอนที่ 9)

---

## ส่วนที่ 1 — Deploy แบบ Repo (ทางที่ง่ายที่สุด)

ถ้าเลือกทางนี้ ข้ามส่วน EC2 ไปได้เลย ผู้ใช้แค่:

```bash
git clone <your-repo-url>.git
cd MIS
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # แล้วใส่ OPENAI_API_KEY ของตัวเอง (ถ้ามี)
echo "https://your-own-site.com" > targets.txt
python audit.py
```

เปิด `report/security_audit_report.html` ด้วยเบราว์เซอร์ จบ

---

## ส่วนที่ 2 — Deploy บน AWS EC2 (ละเอียดทีละขั้น)

### สิ่งที่ต้องมี
- บัญชี AWS (สมัครที่ https://aws.amazon.com — ต้องใช้บัตรเครดิต แต่ Free Tier ฟรี 12 เดือน)
- โปรแกรม SSH (macOS/Linux มีในตัว; Windows ใช้ PowerShell หรือ PuTTY)

---

### ขั้นที่ 1 — ล็อกอินเข้า AWS Console
1. เปิด https://console.aws.amazon.com/
2. เลือก **Root user** หรือ **IAM user** แล้วใส่อีเมล/รหัสผ่าน
   - แนะนำ: อย่าใช้ root ในงานประจำ ให้สร้าง IAM user ที่มีสิทธิ์ `AmazonEC2FullAccess` ไว้ใช้แทน
3. มุมขวาบน เลือก **Region** ที่ใกล้ที่สุด เช่น **Asia Pacific (Singapore) `ap-southeast-1`**
   (Region สำคัญ — ทุกอย่างที่สร้างจะผูกกับ region นี้)

---

### ขั้นที่ 2 — สร้าง EC2 Instance
1. ช่องค้นหาด้านบน พิมพ์ **EC2** → เข้า EC2 Dashboard
2. กดปุ่มส้ม **Launch instance**
3. ตั้งค่าตามนี้:

   **Name:** `security-audit`

   **Application and OS Images (AMI):**
   - เลือก **Ubuntu** → **Ubuntu Server 24.04 LTS (64-bit x86)**
   - (เป็น Free Tier eligible)

   **Instance type:**
   - เลือก **t3.micro** หรือ **t2.micro** (Free Tier eligible, 1 vCPU / 1 GB RAM — พอสำหรับเครื่องมือนี้)
   - ถ้าจะเปิด `--browser` (Playwright/Chromium) แนะนำ **t3.small** (2 GB RAM) ขึ้นไป

   **Key pair (login):** — สำคัญมาก ใช้ SSH เข้าเครื่อง
   - กด **Create new key pair**
   - Name: `security-audit-key`
   - Type: **RSA**, Format: **.pem** (macOS/Linux) หรือ **.ppk** (ถ้าใช้ PuTTY)
   - กด **Create** → ไฟล์ `.pem` จะถูกดาวน์โหลด **เก็บให้ดี ดาวน์โหลดซ้ำไม่ได้**

   **Network settings (Security Group / firewall):**
   - กด **Edit**
   - ลบ rule เริ่มต้นที่เปิด SSH ให้ทุกคน แล้วตั้งใหม่:
     - Type: **SSH**, Port: **22**, Source: **My IP** (จำกัดเฉพาะ IP ของคุณ — ปลอดภัยกว่า `0.0.0.0/0` มาก)
   - **อย่าเปิดพอร์ต 80/443/8000 สู่สาธารณะ** — เครื่องมือนี้ไม่ต้องใช้

   **Configure storage:** 8 GB (ค่าเริ่มต้น) พอ; ถ้าใช้ Playwright ตั้ง **12–16 GB**

4. กด **Launch instance** → รอสักครู่ แล้วกด **View all instances**
5. รอจน **Instance state = Running** และ **Status check = 2/2 checks passed**
6. คลิกที่ instance แล้วจดค่า **Public IPv4 address** (เช่น `13.212.xx.xx`)

---

### ขั้นที่ 3 — เข้าเซิร์ฟเวอร์ผ่าน SSH

#### วิธี A: จากเครื่องตัวเอง (แนะนำ)
บน macOS/Linux (หรือ PowerShell บน Windows):
```bash
# ตั้ง permission ของ key ให้ถูกต้อง (ทำครั้งเดียว)
chmod 400 ~/Downloads/security-audit-key.pem

# เข้าเซิร์ฟเวอร์ ( username ของ Ubuntu AMI คือ ubuntu)
ssh -i ~/Downloads/security-audit-key.pem ubuntu@<PUBLIC_IP>
```
ครั้งแรกจะถาม `Are you sure you want to continue connecting?` → พิมพ์ **yes**

#### วิธี B: ไม่ต้องใช้ไฟล์ key (EC2 Instance Connect)
ในหน้า Instance → กด **Connect** → แท็บ **EC2 Instance Connect** → **Connect**
จะเปิด terminal บนเบราว์เซอร์ให้เลย (ต้องเปิด SSH port 22 ให้ IP ของ AWS ด้วย)

> เข้ามาแล้วจะเห็น prompt ประมาณ `ubuntu@ip-172-31-x-x:~$` = อยู่ในเซิร์ฟเวอร์แล้ว

---

### ขั้นที่ 4 — ติดตั้งระบบพื้นฐานบนเซิร์ฟเวอร์
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3 python3-venv python3-pip git
python3 --version    # ควรเป็น 3.10 ขึ้นไป
```

---

### ขั้นที่ 5 — ดึงโปรเจกต์ + ติดตั้ง dependencies
```bash
# ถ้า repo เป็น private ให้ตั้งค่า git credential / deploy key ก่อน
git clone <your-repo-url>.git
cd MIS

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

### ขั้นที่ 6 — ตั้งค่า API key และเป้าหมาย
```bash
# สร้างไฟล์ .env (อย่า commit ไฟล์นี้ — .gitignore กันไว้แล้ว)
cat > .env << 'EOF'
OPENAI_API_KEY=sk-...ใส่ของคุณ...
# NVD_API_KEY=...ถ้ามี...
EOF
chmod 600 .env      # ให้เฉพาะเจ้าของอ่านได้

# ใส่เป้าหมายที่คุณเป็นเจ้าของ / ได้รับอนุญาต
echo "https://your-own-site.com" > targets.txt
```

> 🔐 **ห้าม** ฝัง API key ลงใน AMI/image หรือ commit ขึ้น git
> ถ้าต้องการปลอดภัยขึ้น ใช้ **AWS Systems Manager Parameter Store** หรือ **Secrets Manager** เก็บ key แทน

---

### ขั้นที่ 7 — รันสแกน
```bash
source .venv/bin/activate       # ถ้ายังไม่ได้ activate
python audit.py                 # ไปป์ไลน์เต็ม
# หรือ
python audit.py -t https://your-own-site.com --max-pages 20
```
รายงานจะอยู่ที่ `report/security_audit_report.html` บนเซิร์ฟเวอร์

---

### ขั้นที่ 8 — (ทางเลือก) เปิดใช้ DOM-XSS ด้วย Playwright
```bash
pip install playwright
sudo apt install -y libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 \
  libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxrandr2 libgbm1 \
  libasound2t64 libpango-1.0-0 libcairo2
python -m playwright install chromium
python audit.py --browser
```

---

### ขั้นที่ 9 — ดึงไฟล์รายงานกลับมาดู (ปลอดภัย)

**อย่าเปิดพอร์ตเว็บสาธารณะ** ให้ใช้วิธีใดวิธีหนึ่ง:

**วิธี A — คัดลอกไฟล์กลับเครื่องด้วย `scp`** (แนะนำ)
รันคำสั่งนี้บน **เครื่องตัวเอง** (ไม่ใช่บนเซิร์ฟเวอร์):
```bash
scp -i ~/Downloads/security-audit-key.pem \
  ubuntu@<PUBLIC_IP>:~/MIS/report/security_audit_report.html \
  ./security_audit_report.html
```
แล้วเปิดไฟล์ด้วยเบราว์เซอร์บนเครื่องตัวเอง

**วิธี B — ดูผ่าน SSH tunnel ชั่วคราว** (ไม่เปิดสู่สาธารณะ)
บนเซิร์ฟเวอร์:
```bash
cd ~/MIS/report && python3 -m http.server 8000 --bind 127.0.0.1
```
บนเครื่องตัวเอง (เปิด terminal ใหม่):
```bash
ssh -i ~/Downloads/security-audit-key.pem -L 8000:localhost:8000 ubuntu@<PUBLIC_IP>
```
แล้วเปิดเบราว์เซอร์ที่ `http://localhost:8000/security_audit_report.html`
(เสร็จแล้วกด `Ctrl+C` ปิด http.server)

---

### ขั้นที่ 10 — (ทางเลือก) ตั้งสแกนอัตโนมัติด้วย cron
สแกนทุกวันตี 2 แล้วเก็บรายงานตามวันที่:
```bash
crontab -e
```
เพิ่มบรรทัด (แก้ path ให้ตรง):
```cron
0 2 * * * cd /home/ubuntu/MIS && /home/ubuntu/MIS/.venv/bin/python audit.py -o report/report-$(date +\%F).html >> /home/ubuntu/MIS/cron.log 2>&1
```
ประวัติการสแกนจะสะสมใน `report/history.sqlite3` และกราฟแนวโน้ม/regression ในรายงานจะทำงานอัตโนมัติ

---

### ขั้นที่ 11 — Hardening & ประหยัดค่าใช้จ่าย
- **Security Group:** ล็อก SSH ไว้ที่ IP ของคุณเท่านั้น อย่าเปิด `0.0.0.0/0`
- **อัปเดตระบบ:** `sudo apt update && sudo apt upgrade -y` เป็นระยะ
- **ปิดเครื่องเมื่อไม่ใช้:** ในหน้า Instance → **Instance state → Stop** (หยุดคิดค่า compute; ค่า storage ยังคิดนิดหน่อย)
- **ลบทิ้งเมื่อเลิกใช้:** **Instance state → Terminate** (ลบถาวร) แล้วลบ key pair/security group ที่ไม่ใช้
- **งบประมาณ:** ตั้ง **AWS Budgets** แจ้งเตือนเมื่อค่าใช้จ่ายเกินที่กำหนด
- **ความลับ:** เก็บ API key ใน Parameter Store/Secrets Manager แทนไฟล์ `.env` ถ้าทำระดับ production

---

## ⚖️ ข้อควรระวังด้านกฎหมาย & นโยบาย AWS
- สแกนได้เฉพาะระบบที่ **คุณเป็นเจ้าของหรือได้รับอนุญาตเป็นลายลักษณ์อักษร** เท่านั้น
- AWS อนุญาตให้ทดสอบความปลอดภัย **ทรัพยากรของคุณเอง** ได้ แต่การยิงสแกนไปยังระบบภายนอก
  โดยไม่ได้รับอนุญาตถือว่าผิดทั้งกฎหมายและ **AWS Acceptable Use Policy**
- เก็บหลักฐานการอนุญาต (scope, สัญญา) ไว้เสมอ

---

## สรุปสั้น ๆ
- **แค่ส่งงาน/แจกให้คนใช้** → เป็น repo ให้ clone พอ ไม่ต้อง EC2
- **อยาก IP คงที่ / สแกนอัตโนมัติ** → EC2 t3.micro (Free Tier) ทำตามขั้นที่ 1–10
- **อย่า** เปิดรายงานสู่อินเทอร์เน็ต ใช้ `scp`/SSH tunnel เท่านั้น
