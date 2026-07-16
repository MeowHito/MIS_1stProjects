# Web frontend + backend (vertical slice)

A web wrapper around the existing `security_audit` scanner. The tester supplies
their **own** API key and a target URL they own, confirms ownership by typing
`ยืนยัน`, and watches a live scan render into a full report they can view and
download.

```
backend/    FastAPI — wraps security_audit.Auditor, streams progress over SSE
frontend/   Next.js (App Router) — classic landing + neon "running" scene
security_audit/   shared scanner core (used by both the CLI and the backend)
```

Frontend and backend are independent top-level folders so they can be built and
deployed separately. For the EC2 (Docker Compose) deployment see **DEPLOY.md**.

## What this slice does

- Landing page: project title, a small **Haru** launcher, inputs for API key +
  URL, an ownership checkbox, and a typed `ยืนยัน` confirmation gate.
- On submit → backend starts a scan on a worker thread and streams every log
  line back over Server-Sent Events.
- Running screen: a neon/future animation driven by the real scan progress.
- On finish → view the HTML report inline / open in a new tab, and download it
  as **HTML** or **ZIP**. (PDF / PNG / Figma are stubbed as "next phase".)

## Key handling (by design)

- The API key is sent over the POST body (use HTTPS in any real deployment).
- On the server it is immediately sealed with an **ephemeral per-process key**
  (`app/crypto.py`) and only ever held as ciphertext in memory.
- It is decrypted for the single moment the scan needs it, then scrubbed.
- It is **never** written to disk, a database, or logs. Restarting the server
  forgets everything.

## Run it

Two terminals, from the repo root.

**Backend** (uses the project venv):

```bash
.venv/bin/pip install -r backend/requirements.txt   # first time only
.venv/bin/uvicorn backend.app.main:app --reload --port 8000
```

**Frontend**:

```bash
cd frontend
npm install          # first time only
npm run dev          # http://localhost:3000
```

Open http://localhost:3000. The frontend talks to `http://localhost:8000` by
default; override with `NEXT_PUBLIC_API_BASE` if the backend runs elsewhere.

## Not in this slice (next phases)

- PDF / PNG / Figma export (needs a renderer + the Figma API).
- Real Haru voice/command wiring (voice lives in `haru.py` today).
- AuthN for the web app itself, job persistence, and multi-user concurrency
  limits — required before any public deployment.
- Hardened target-ownership verification (a typed confirmation is not proof).
