"""FastAPI entrypoint.

Run (from repo root, with the project venv):
  .venv/bin/uvicorn backend.app.main:app --reload --port 8000

Flow:
  POST /api/scan            start a scan (key + url + typed confirmation)
  GET  /api/scan/{id}/stream   SSE progress feed (drives the frontend animation)
  GET  /api/scan/{id}          status snapshot
  GET  /api/scan/{id}/report   the rendered HTML report (for in-page viewing)
  GET  /api/scan/{id}/download the report as html | zip  (pdf/png = next phase)
"""

from __future__ import annotations

import asyncio
import io
import os
import zipfile
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from . import jobs

app = FastAPI(title="Agentic Security Audit — Web API", version="0.1.0")

# Allowed browser origins. Same-origin deploys (frontend + backend behind one
# nginx) need none, but the dev server is cross-origin. Override in production
# with ALLOWED_ORIGINS="https://your-domain" (comma-separated for several).
_default_origins = "http://localhost:3000,http://127.0.0.1:3000"
_origins = [
    o.strip()
    for o in os.getenv("ALLOWED_ORIGINS", _default_origins).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

# The exact word the tester must type to confirm they own the target.
CONFIRM_WORD = "ยืนยัน"


class ScanRequest(BaseModel):
    api_key: str = Field(min_length=1)
    url: str = Field(min_length=1)
    # Ownership gate: the frontend makes the user type this literally.
    confirm_text: str = Field(min_length=1)


@app.post("/api/scan")
async def start_scan(req: ScanRequest) -> dict:
    if req.confirm_text.strip() != CONFIRM_WORD:
        raise HTTPException(422, f'Confirmation must be exactly "{CONFIRM_WORD}".')
    url = req.url.strip()
    if not url.startswith(("http://", "https://")):
        raise HTTPException(422, "URL must start with http:// or https://")

    job = jobs.registry.create(url=url, api_key=req.api_key)
    # Run the blocking scan off the event loop; forget the plaintext key here.
    asyncio.get_running_loop().run_in_executor(None, jobs.run_job, job)
    return {"job_id": job.id, "status": job.status}


@app.get("/api/scan/{job_id}")
async def scan_status(job_id: str) -> dict:
    job = jobs.registry.get(job_id)
    if not job:
        raise HTTPException(404, "Unknown job")
    return {
        "job_id": job.id,
        "url": job.url,
        "status": job.status,
        "error": job.error,
        "has_report": bool(job.report_path and Path(job.report_path).exists()),
    }


@app.get("/api/scan/{job_id}/stream")
async def scan_stream(job_id: str) -> StreamingResponse:
    job = jobs.registry.get(job_id)
    if not job:
        raise HTTPException(404, "Unknown job")
    queue = jobs.registry.attach_stream(job)

    async def event_source():
        # If the scan already finished before the client connected, flush + end.
        while True:
            item = await queue.get()
            if item is jobs.DONE:
                yield "event: end\ndata: {}\n\n"
                return
            # SSE frames must not contain bare newlines in the data field.
            for line in str(item).splitlines() or [""]:
                yield f"data: {line}\n\n"

    return StreamingResponse(
        event_source(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _load_report(job_id: str) -> tuple[jobs.Job, str]:
    job = jobs.registry.get(job_id)
    if not job:
        raise HTTPException(404, "Unknown job")
    if not job.report_path or not Path(job.report_path).exists():
        raise HTTPException(409, "Report not ready")
    return job, Path(job.report_path).read_text(encoding="utf-8")


@app.get("/api/scan/{job_id}/report", response_class=HTMLResponse)
async def scan_report(job_id: str) -> HTMLResponse:
    _, html = _load_report(job_id)
    return HTMLResponse(html)


@app.get("/api/scan/{job_id}/download")
async def scan_download(job_id: str, format: str = "html") -> Response:
    _, html = _load_report(job_id)
    stem = f"security-audit-{job_id[:8]}"

    if format == "html":
        return Response(
            html,
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="{stem}.html"'},
        )
    if format == "zip":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"{stem}.html", html)
        return Response(
            buf.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{stem}.zip"'},
        )
    # pdf / png / figma are the next phase (need a renderer / Figma API).
    raise HTTPException(501, f'Export format "{format}" is not implemented yet.')


@app.get("/api/health")
async def health() -> dict:
    return {"ok": True}
