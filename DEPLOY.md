# Deploy to AWS EC2

การ deploy ทั้งระบบ (scanner + web) ลง EC2 หนึ่งเครื่อง ด้วย Docker Compose
โดยมี nginx เป็น reverse proxy อยู่หน้าสุดที่ port 80

```
Internet ── :80 ── nginx ──┬── /       → frontend (Next.js  :3000)
                           └── /api/    → backend  (FastAPI  :8000)
                                              │
                                              └── security_audit (bundle อยู่ใน image)
```

ทุกอย่างอยู่ origin เดียวกัน → เบราว์เซอร์เรียก API แบบ same-origin ไม่ต้องตั้ง CORS

---

## 0. โครงสร้าง repo — ใช้ repo เดียว (monorepo)

**ใช้ repo เดียวจบทั้งหมด ไม่ต้องแยก** เพราะ:

- `backend/Dockerfile` ต้อง build จาก **repo root** (`context: .`) เนื่องจาก FastAPI
  `import` แพ็กเกจ `security_audit/` ที่อยู่ root แล้ว `COPY security_audit ./security_audit`
  เข้าไปใน image โดยตรง — scanner กับ backend ผูกกันแน่น
- `docker-compose.yml` orchestrate ทั้ง 3 service (backend / frontend / nginx) จากไฟล์เดียว
- deploy = `git pull` ครั้งเดียวได้ทุกอย่างที่ version ตรงกัน ไม่ต้องซิงก์ข้าม repo

โครงในหนึ่ง repo:

```
MIS/
├─ security_audit/        # แพ็กเกจ scanner (แชร์เข้า backend image)
├─ backend/               # FastAPI wrapper + Dockerfile (context = root)
├─ frontend/              # Next.js + Dockerfile (context = ./frontend)
├─ deploy/nginx.conf      # config ของ reverse proxy
├─ docker-compose.yml     # orchestrate ทั้ง 3 service
├─ .env.example           # คีย์/ค่า config (คัดลอกเป็น .env)
└─ DEPLOY.md
```

> จะแยก repo ต่อเมื่อไปถึงจุดที่ต้อง scale backend หลาย instance / ทำ scanner เป็น
> pip package ที่มี version ของตัวเอง — ตอนนี้ยังไม่คุ้ม (ดูหัวข้อ "ข้อจำกัด" ด้านล่าง)

**สิ่งที่ห้าม commit** (มีใน `.gitignore` แล้ว): `.env`, `.venv`, `node_modules`,
`report/`. ตรวจก่อน push ว่าคีย์จริงไม่หลุดเข้า git

---

## 1. สร้าง EC2 instance

- **AMI:** Amazon Linux 2023 (หรือ Ubuntu 22.04+)
- **ขนาด:** เริ่มที่ `t3.small` ก็พอ (สแกนเน้น I/O — ค่อยขยับถ้าไม่พอ)
- **Storage:** 20 GB gp3 (image + report มีขนาดพอควร)
- **Security group (inbound):**
  | Port | Source | ใช้ทำอะไร |
  |------|--------|-----------|
  | 22/tcp | IP ของคุณเท่านั้น | SSH |
  | 80/tcp | 0.0.0.0/0 | HTTP |
  | 443/tcp | 0.0.0.0/0 | HTTPS (หลังใส่ TLS — ดูข้อ 6) |

---

## 2. ติดตั้ง Docker + Compose

Amazon Linux 2023:

```bash
sudo dnf update -y
sudo dnf install -y docker git
sudo systemctl enable --now docker
sudo usermod -aG docker ec2-user        # ต้อง logout/login ใหม่หลังคำสั่งนี้

# Compose v2 (plugin):
sudo mkdir -p /usr/libexec/docker/cli-plugins
sudo curl -SL https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64 \
  -o /usr/libexec/docker/cli-plugins/docker-compose
sudo chmod +x /usr/libexec/docker/cli-plugins/docker-compose

docker compose version                  # ตรวจว่าใช้ได้
```

Ubuntu ให้ใช้ `sudo apt-get install -y docker.io docker-compose-plugin git` แทน

---

## 3. ดึงโค้ดมาแล้วรัน

```bash
git clone <your-repo-url> app && cd app

cp .env.example .env
nano .env                               # ใส่ค่าที่ต้องการ (ดูข้อ 4)

docker compose up -d --build
```

เสร็จ — เปิด `http://<EC2-public-IP>/`

คำสั่งที่ใช้บ่อย:

```bash
docker compose ps                       # ดูสถานะ service
docker compose logs -f backend          # ดู log การสแกน
docker compose logs -f nginx
docker compose down                     # หยุดทั้งหมด
git pull && docker compose up -d --build  # redeploy หลังอัปเดตโค้ด
```

---

## 4. ตั้งค่า `.env`

คัดลอกจาก `.env.example` ทุกค่าเป็น **optional** — ไม่ใส่ก็รันได้ด้วย fallback แบบ deterministic

| ตัวแปร | จำเป็น | ใช้ทำอะไร |
|--------|--------|-----------|
| `OPENAI_API_KEY` | ไม่ | เปิด pentest agent แบบ LLM + สรุปรายงานสองภาษา |
| `NVD_API_KEY` | ไม่ | เพิ่ม rate limit ตอน correlate CVE |
| `ALLOWED_ORIGINS` | ไม่ | same-origin ผ่าน nginx อยู่แล้ว ปกติเว้นว่างได้ |
| `AUDITOR_NAME` / `AUDITOR_ROLE` / `COMPANY_NAME` | ไม่ | ชื่อผู้ตรวจที่แสดงในรายงาน |

> **API key ของเป้าหมาย** ที่ผู้ใช้กรอกในหน้าเว็บ ไม่ได้อยู่ใน `.env` — มันถูกส่งมาใน
> request body, เก็บในหน่วยความจำแบบเข้ารหัส (`backend/app/crypto.py`) และลบทิ้งหลังสแกน
> ไม่เคยเขียนลงดิสก์หรือ log จึง **ต้องมี TLS** ก่อนเปิดใช้จริง (ดูข้อ 6)

---

## 5. แต่ละ service คืออะไร

| Service | build จาก | Port | หมายเหตุ |
|---------|-----------|------|----------|
| backend | `backend/Dockerfile` (context = **repo root**) | 8000 | bundle `security_audit`. **1 worker** — job state อยู่ในหน่วยความจำ ไม่มี DB |
| frontend | `frontend/Dockerfile` (context = `./frontend`) | 3000 | Next.js standalone, API base = `""` (same-origin) |
| nginx | `nginx:alpine` | 80 | ใช้ `deploy/nginx.conf`, ปิด buffering ให้ SSE |

---

## 6. เพิ่ม HTTPS (แนะนำก่อนใช้งานจริง)

ชี้ A record ของโดเมนมาที่ IP ของ EC2 แล้วเลือกทางใดทางหนึ่ง:

**ทางเลือก A — certbot ที่ nginx (คุมเองในเครื่อง):**
```bash
sudo dnf install -y certbot
sudo certbot certonly --standalone -d your-domain.com   # หยุด nginx container ก่อนชั่วคราว
```
แล้วเพิ่ม server block `listen 443 ssl;` ใน `deploy/nginx.conf` (mirror location `/` และ `/api/`
เดิม) พร้อม mount โฟลเดอร์ cert เข้า container และ redirect 80 → 443

**ทางเลือก B — AWS ALB + ACM (ง่ายต่อการต่ออายุ cert):**
วาง Application Load Balancer ที่มี ACM certificate ไว้หน้า EC2, terminate TLS ที่ ALB,
แล้วให้เครื่องรับ traffic ที่ port 80 ภายใน VPC เท่านั้น (ปรับ security group ให้รับ 80
จาก ALB security group แทน 0.0.0.0/0)

---

## 7. ข้อจำกัดและเรื่องที่ต้องรู้ในการ operate

- **Job อยู่ในหน่วยความจำ, worker เดียว** — เป็นไปตามดีไซน์ "ไม่มี database, ไม่เก็บคีย์"
  แต่แปลว่า: restart container แล้วสแกนที่ค้างอยู่จะหาย และยังขยาย backend หลาย instance
  ไม่ได้ ต้องทำ job persistence + shared store สำหรับคีย์ที่เข้ารหัสก่อนถึงจะ scale out ได้
  (นี่คือจุดที่ค่อยพิจารณาแยก repo)
- **รายงาน** ถูกเขียนใน temp dir ของ container และ serve กลับตอนร้องขอ — หายเมื่อ restart
  ถ้าจะเก็บให้ดาวน์โหลดออกมา หรือ mount volume ถาวร
- **การใช้งาน / กฎหมาย** — ช่องพิมพ์ `ยืนยัน` เป็นแค่ speed bump ไม่ใช่หลักฐานความเป็นเจ้าของ
  ก่อนเปิด public ต้องเพิ่ม auth จริงของตัวเว็บ + ตรวจสิทธิ์เจ้าของเป้าหมายให้เข้มขึ้น
  และจำกัดว่าใครเข้าถึง port 80 ได้
- **อัปเดต:** `git pull && docker compose up -d --build` — Compose จะ rebuild เฉพาะ image
  ที่เปลี่ยนแล้ว recreate container นั้น
