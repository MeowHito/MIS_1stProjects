# 🛡️ เครื่องมือตรวจสอบความปลอดภัยเว็บไซต์แบบมืออาชีพ

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.0.1-orange.svg)](https://github.com/yourusername/security-audit)

เครื่องมือสแกนความปลอดภัยเว็บแอปพลิเคชันระดับองค์กร ที่สร้างรายงาน PDF แบบมืออาชีพพร้อมการวิเคราะห์ด้วย AI เหมาะสำหรับ Freelance Security Consultant, Penetration Tester และองค์กรที่ใส่ใจความปลอดภัย

![Exaple](asset/Example.png)

## ✨ ฟีเจอร์เด่น

### 🔍 การตรวจสอบความปลอดภัยที่ครอบคลุม
- **วิเคราะห์ Security Headers** - HSTS, CSP, X-Frame-Options และอื่นๆ
- **ตรวจสอบ SSL/TLS** - ตรวจสอบใบรับรอง, ความแข็งแรงของ cipher, เวอร์ชันโปรโตคอล
- **ทดสอบช่องโหว่ XSS** - ทดสอบหลายรูปแบบสำหรับ Reflected XSS
- **ตรวจจับ SQL Injection** - ทดสอบแบบ Error-based และ Behavior-based
- **ความปลอดภัยของ Cookie** - ตรวจสอบ Secure, HttpOnly และ SameSite
- **การรั่วไหลข้อมูล** - ตรวจหาไฟล์ที่ละเอียดอ่อนและ Directory Listing
- **ตรวจสอบ CORS Policy** - ตรวจสอบการตั้งค่าและ Origin validation

### 📊 รายงานแบบมืออาชีพ
- **Executive Summary** - คะแนนความปลอดภัย (0-100) พร้อมประเมินความเสี่ยง
- **Branding & Identity** - ข้อมูลผู้ตรวจสอบที่ปรับแต่งได้
- **เอกสาร Methodology** - แนวทางการทดสอบและเครื่องมือที่ใช้
- **การวิเคราะห์ด้วย AI** - คำแนะนำจาก GPT-4o-mini
- **Legal Disclaimer** - ข้อจำกัดความรับผิดทางกฎหมายที่ครบถ้วน
- **PDF สวยงาม** - มีเลขหน้า, header, สีตาม severity

### 🎯 ฟีเจอร์ระดับองค์กร
- คำนวณคะแนนความปลอดภัยพร้อมระดับความเสี่ยง
- ประเมินผลกระทบทางธุรกิจ
- จัดลำดับความสำคัญตาม Severity (Critical/High/Medium/Low/Info)
- คำแนะนำการแก้ไขที่ละเอียด
- รองรับการสแกนหลายเป้าหมาย

## 📋 สารบัญ

- [การติดตั้ง](#การติดตั้ง)
- [เริ่มต้นใช้งาน](#เริ่มต้นใช้งาน)
- [การตั้งค่า](#การตั้งค่า)
- [วิธีใช้งาน](#วิธีใช้งาน)
- [โครงสร้างรายงาน](#โครงสร้างรายงาน)
- [การปรับแต่ง](#การปรับแต่ง)
- [ตัวอย่าง](#ตัวอย่าง)
- [แนวทางปฏิบัติที่ดี](#แนวทางปฏิบัติที่ดี)
- [ข้อจำกัด](#ข้อจำกัด)
- [การมีส่วนร่วม](#การมีส่วนร่วม)
- [สัญญาอนุญาต](#สัญญาอนุญาต)
- [ข้อปฏิเสธความรับผิด](#ข้อปฏิเสธความรับผิด)

## 🚀 การติดตั้ง

### ความต้องการของระบบ
- Python 3.8 ขึ้นไป
- pip package manager
- OpenAI API key (สำหรับการวิเคราะห์ด้วย AI)

### ขั้นตอนที่ 1: Clone Repository
```bash
git clone https://github.com/yourusername/security-audit.git
cd security-audit
```

### ขั้นตอนที่ 2: สร้าง Virtual Environment (แนะนำ)
```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# Linux/Mac
python3 -m venv .venv
source .venv/bin/activate
```

### ขั้นตอนที่ 3: ติดตั้ง Dependencies
```bash
pip install -r requirements.txt
```

**ไฟล์ requirements.txt:**
```text
requests>=2.31.0
openai>=1.0.0
reportlab>=4.0.0
```

### ขั้นตอนที่ 4: ตั้งค่า API Key
```bash
# Windows (Command Prompt)
set OPENAI_API_KEY=your-api-key-here

# Windows (PowerShell)
$env:OPENAI_API_KEY="your-api-key-here"

# Linux/Mac
export OPENAI_API_KEY="your-api-key-here"
```

## ⚡ เริ่มต้นใช้งาน

### 1. สร้างไฟล์ targets.txt
สร้างไฟล์ `targets.txt` และใส่ URL ที่ต้องการสแกน:
```text
https://example.com
https://yoursite.com
https://test-app.com
```

### 2. รันโปรแกรม
```bash
python audit.py
```

### 3. ตรวจสอบรายงาน
รายงานจะถูกสร้างที่:
```
report/security_audit_report.pdf
```

## ⚙️ การตั้งค่า

### ปรับแต่งข้อมูลผู้ตรวจสอบ

แก้ไขการตั้งค่าที่ด้านบนของไฟล์ `audit.py`:

```python
# Audit Configuration
AUDITOR_NAME = "พีระพัฒน์ มิคะนุช"  # เปลี่ยนเป็นชื่อของคุณ
AUDITOR_ROLE = "Freelance Security Consultant"  # ตำแหน่งของคุณ
TOOL_NAME = "Security Audit"
TOOL_VERSION = "V.0.0.1"
COMPANY_NAME = "Independent Security Audit"  # ชื่อบริษัทของคุณ
```

### การตั้งค่า API

เครื่องมือใช้ GPT-4o-mini ของ OpenAI สำหรับการวิเคราะห์อัจฉริยะ 
รับ API key ได้ที่: [OpenAI Platform](https://platform.openai.com/api-keys)

**ราคา API (โดยประมาณ):**
- GPT-4o-mini: ~$0.15 ต่อ 1M tokens
- การสแกน 1 เว็บไซต์ใช้ประมาณ 5,000-10,000 tokens (~$0.001-0.002)

## 📖 วิธีใช้งาน

### การสแกนพื้นฐาน
```bash
python audit.py
```

### การสแกนหลายเป้าหมาย
เพิ่ม URL หลายๆ ตัวใน `targets.txt`:
```text
https://site1.com
https://site2.com/app
https://api.example.com
https://staging.yourapp.com
```

### การใช้งานแบบ Script
```python
from audit import SecurityAuditor

# สร้าง auditor instance
auditor = SecurityAuditor(api_key="your-api-key")

# สแกนเป้าหมาย
issues = auditor.scan_target("https://example.com")

# สร้างรายงาน
results = {"https://example.com": issues}
auditor.generate_professional_report(results)
```

### ตัวเลือกการใช้งาน

**ปิดการใช้ AI Analysis (ประหยัดค่า API):**
```python
# แก้ไขใน audit.py
def summarize_with_ai(self, findings):
    return "Manual analysis required."  # ปิด AI
```

**เปลี่ยนที่อยู่รายงาน:**
```python
auditor.generate_professional_report(
    results, 
    filename="custom_path/my_report.pdf"
)
```

## 📄 โครงสร้างรายงาน

รายงาน PDF ที่สร้างขึ้นประกอบด้วย:

### 1. **หน้าปก (Cover Page)**
   - ชื่อรายงานและโลโก้
   - ข้อมูลผู้ตรวจสอบ
   - วันที่และเวลา
   - ประกาศความเป็นความลับ

### 2. **ข้อปฏิเสธความรับผิด (Legal Disclaimer)**
   - วัตถุประสงค์และขอบเขต
   - การอนุญาต
   - ข้อจำกัดความรับผิด
   - การปกป้องทางกฎหมาย
   - 9 ข้อที่ครบถ้วน

### 3. **สรุปผู้บริหาร (Executive Summary)**
   - คะแนนความปลอดภัย (0-100)
   - ระดับความเสี่ยง (Low/Medium/High/Critical)
   - สถิติแยกตาม Severity
   - การวิเคราะห์ผลกระทบทางธุรกิจ
   - คำแนะนำสำคัญ

### 4. **วิธีการตรวจสอบ (Methodology)**
   - แนวทางการทดสอบ
   - เครื่องมือและเทคโนโลยี
   - หมวดหมู่ความปลอดภัย
   - การจำแนก Severity
   - ข้อจำกัดของการประเมิน

### 5. **รายละเอียดช่องโหว่ (Detailed Findings)**
   - วิเคราะห์แยกตามเป้าหมาย
   - จัดกลุ่มตามหมวดหมู่
   - เรียงตาม Severity
   - คำอธิบายผลกระทบ
   - ขั้นตอนการแก้ไข
   - การวิเคราะห์ด้วย AI

## 🎨 การปรับแต่ง

### เปิด/ปิดการตรวจสอบ

แก้ไขใน method `scan_target`:

```python
checks = [
    ("Security Headers", self.check_security_headers),
    ("SSL/TLS", self.check_ssl_tls),
    ("XSS", self.check_xss_vulnerabilities),
    # ("SQL Injection", self.check_sql_injection),  # ปิดการใช้งาน
    ("Cookie Security", self.check_cookie_security),
    ("Information Disclosure", self.check_information_disclosure),
    ("CORS Policy", self.check_cors_policy)
]
```

### เพิ่มการตรวจสอบแบบกำหนดเอง

```python
def check_custom_vulnerability(self, url):
    """การตรวจสอบความปลอดภัยที่กำหนดเอง"""
    issues = []
    category = "Custom Security Check"
    
    try:
        r = self.session.get(url, timeout=10)
        
        # Logic การทดสอบของคุณ
        if "sensitive_data" in r.text:
            issues.append({
                'issue': 'พบข้อมูลที่ละเอียดอ่อนถูกเปิดเผย',
                'severity': 'High',
                'category': category,
                'impact': 'ข้อมูลลูกค้าอาจถูกขโมย',
                'recommendation': 'ลบข้อมูลที่ละเอียดอ่อนออกจากหน้าเว็บ'
            })
    except Exception as e:
        pass
    
    return issues

# เพิ่มใน checks list
checks.append(("Custom Check", self.check_custom_vulnerability))
```

### ปรับแต่งน้ำหนัก Severity

แก้ไขใน method `calculate_security_score`:

```python
severity_weights = {
    'Critical': 25,  # เพิ่มน้ำหนักจาก 20 เป็น 25
    'High': 15,      # เพิ่มจาก 10 เป็น 15
    'Medium': 5,
    'Low': 2,
    'Info': 0
}
```

### เปลี่ยนสีในรายงาน

```python
severity_colors = {
    'Critical': colors.HexColor('#8B0000'),  # Dark Red
    'High': colors.HexColor('#FF0000'),      # Red
    'Medium': colors.HexColor('#FFA500'),    # Orange
    'Low': colors.HexColor('#0000FF'),       # Blue
    'Info': colors.HexColor('#808080')       # Gray
}
```

## 💡 ตัวอย่างการใช้งาน

### ตัวอย่างที่ 1: สแกนเว็บไซต์เดียว
```bash
# สร้างไฟล์ targets.txt
echo "https://example.com" > targets.txt

# รันการสแกน
python audit.py
```

### ตัวอย่างที่ 2: สแกนหลายเว็บไซต์
```bash
# สร้าง targets.txt ด้วยหลาย URL
cat > targets.txt << EOF
https://main-site.com
https://api.main-site.com
https://staging.main-site.com
EOF

# รันการสแกน
python audit.py
```

### ตัวอย่างที่ 3: ใช้ในสคริปต์อัตโนมัติ
```python
#!/usr/bin/env python3
import os
from audit import SecurityAuditor

# ตั้งค่า
targets = [
    "https://client1.com",
    "https://client2.com",
    "https://client3.com"
]

api_key = os.getenv('OPENAI_API_KEY')
auditor = SecurityAuditor(api_key)

# สแกนทุก target
for target in targets:
    print(f"Scanning {target}...")
    issues = auditor.scan_target(target)
    
    # สร้างรายงานแยกต่างหาก
    results = {target: issues}
    filename = f"report/{target.replace('https://', '').replace('/', '_')}.pdf"
    auditor.generate_professional_report(results, filename)
    
print("All scans completed!")
```

## 📚 แนวทางปฏิบัติที่ดี

### 1. การรับอนุญาต
- ✅ **ต้องมี**: รับอนุญาตเป็นลายลักษณ์อักษรก่อนสแกนทุกครั้ง
- ❌ **อย่าทำ**: สแกนเว็บไซต์โดยไม่ได้รับอนุญาต (ผิดกฎหมาย)

### 2. การตั้งเวลา
- สแกนในช่วงเวลาที่มีผู้ใช้น้อย (เช่น กลางคืน)
- หลีกเลี่ยงการสแกนระหว่าง Peak Hours

### 3. การจำกัดอัตรา (Rate Limiting)
```python
import time

# เพิ่ม delay ระหว่างการทดสอบ
for payload in xss_payloads:
    test_url = f"{url}?q={payload}"
    r = self.session.get(test_url, timeout=10)
    time.sleep(1)  # รอ 1 วินาที
```

### 4. การจัดการ API Key
```bash
# อย่า hardcode API key ในโค้ด
# ใช้ environment variables แทน
export OPENAI_API_KEY="sk-..."

# หรือใช้ไฟล์ .env (ห้ามเอาขึ้น git)
echo "OPENAI_API_KEY=sk-..." > .env
```

### 5. การเก็บรักษารายงาน
- เข้ารหัสรายงานถ้ามีข้อมูลที่ละเอียดอ่อน
- ลบรายงานเก่าตามนโยบายการเก็บรักษาข้อมูล
- ส่งรายงานผ่านช่องทางที่ปลอดภัย (Encrypted email)

## ⚠️ ข้อจำกัด

### ข้อจำกัดทางเทคนิค
- **การตรวจสอบแบบพื้นฐาน**: ไม่ใช่การทดสอบแบบลึกซึ้งเหมือน Burp Suite หรือ OWASP ZAP
- **ไม่มี Authentication**: ไม่สามารถทดสอบส่วนที่ต้อง login ได้
- **JavaScript จำกัด**: ไม่สามารถวิเคราะห์ Dynamic JavaScript ที่ซับซ้อน
- **False Positives**: อาจมีการแจ้งเตือนที่ไม่ใช่ช่องโหว่จริง

### ข้อจำกัดทางกฎหมาย
- ต้องได้รับอนุญาตก่อนสแกน
- ห้ามใช้เพื่อการโจมตี
- ผู้ใช้รับผิดชอบการใช้งานเอง

### การแก้ไขข้อจำกัด
```python
# เพิ่มการทดสอบที่ลึกซึ้งขึ้น
# ใช้ร่วมกับเครื่องมืออื่นๆ เช่น:
# - Burp Suite Professional
# - OWASP ZAP
# - Nessus
# - Acunetix
```

## 🤝 การมีส่วนร่วม

เรายินดีรับ contributions! 

### วิธีการ Contribute
1. Fork repository
2. สร้าง feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit การเปลี่ยนแปลง (`git commit -m 'Add some AmazingFeature'`)
4. Push ไปยัง branch (`git push origin feature/AmazingFeature`)
5. เปิด Pull Request

### แนวทางการ Contribute
- เขียนโค้ดที่ชัดเจนและมี comments
- เพิ่ม unit tests สำหรับฟีเจอร์ใหม่
- อัพเดท documentation
- ปฏิบัติตาม PEP 8 style guide

## 📜 สัญญาอนุญาต

โครงการนี้อยู่ภายใต้สัญญาอนุญาต MIT License - ดูรายละเอียดใน [LICENSE](LICENSE)

```
MIT License

Copyright (c) 2024 พีระพัฒน์ มิคะนุช

สามารถใช้งาน แก้ไข และเผยแพร่ได้อย่างเสรี
```

## ⚖️ ข้อปฏิเสธความรับผิด

**⚠️ คำเตือนสำคัญ:**

เครื่องมือนี้จัดทำขึ้นเพื่อวัตถุประสงค์ด้านการศึกษาและการทดสอบความปลอดภัยที่ได้รับอนุญาตเท่านั้น

- ✅ **ใช้ได้**: ทดสอบระบบที่คุณเป็นเจ้าของหรือได้รับอนุญาตอย่างชัดเจน
- ❌ **ห้ามใช้**: โจมตีหรือทดสอบระบบโดยไม่ได้รับอนุญาต
- ⚠️ **ผู้พัฒนาไม่รับผิดชอบ**: ความเสียหายที่เกิดจากการใช้งานที่ไม่เหมาะสม

**กฎหมายที่เกี่ยวข้อง:**
- พ.ร.บ. ว่าด้วยการกระทำผิดเกี่ยวกับคอมพิวเตอร์ พ.ศ. 2560 (ไทย)
- Computer Fraud and Abuse Act (สหรัฐฯ)
- Computer Misuse Act (UK)

**การใช้งานที่ถูกกฎหมาย:**
1. ได้รับอนุญาตเป็นลายลักษณ์อักษร
2. อยู่ในขอบเขตที่ตกลง
3. มีสัญญาการให้บริการ (ถ้าเป็น Freelance/Consultant)
4. ปฏิบัติตามกฎหมายท้องถิ่น

## 📞 การติดต่อ

**ผู้พัฒนา:** พีระพัฒน์ มิคะนุช
- **Email:** your.email@example.com
- **GitHub:** [@yourusername](https://github.com/yourusername)
- **LinkedIn:** [Your LinkedIn](https://linkedin.com/in/yourprofile)

## 🙏 กิตติกรรมประกาศ

เครื่องมือนี้สร้างขึ้นด้วย:
- [Python](https://www.python.org/) - ภาษาโปรแกรม
- [Requests](https://requests.readthedocs.io/) - HTTP library
- [ReportLab](https://www.reportlab.com/) - PDF generation
- [OpenAI GPT-4o-mini](https://openai.com/) - AI analysis

## 📈 Roadmap

### Version 0.1.0 (กำลังพัฒนา)
- [ ] เพิ่ม CLI arguments
- [ ] รองรับ Authentication (Basic, Token, OAuth)
- [ ] เพิ่มการทดสอบ API endpoints
- [ ] Export เป็น JSON/CSV
- [ ] Dashboard แบบ Web UI

### Version 0.2.0 (แผนอนาคต)
- [ ] Database สำหรับเก็บประวัติการสแกน
- [ ] การเปรียบเทียบผลการสแกนข้ามเวลา
- [ ] Integration กับ CI/CD
- [ ] Plugin system สำหรับ custom checks
- [ ] Support Docker container

## 📊 สถิติโครงการ

- **Lines of Code:** ~1,500+
- **Security Checks:** 7 categories
- **Report Pages:** 10-20+ pages
- **Supported Platforms:** Windows, Linux, macOS

---

<div align="center">

**⭐ ถ้าชอบโปรเจคนี้ อย่าลืมกด Star ⭐**

Made with ❤️ by Peeraphat (Computer Science Student)

[Report Bug](https://github.com/yourusername/security-audit/issues) · [Request Feature](https://github.com/yourusername/security-audit/issues)

</div>
