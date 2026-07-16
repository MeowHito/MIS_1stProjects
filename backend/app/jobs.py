"""Scan job lifecycle: registry, progress streaming, and the runner.

A "job" is one scan of one target. It holds an encrypted API key, a live log
buffer, and a status. Jobs live in memory only (a dict) — there is no database,
matching the requirement that nothing about a scan (least of all the key) is
persisted. Restarting the server forgets every job.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from security_audit.config import ScanConfig
from security_audit.core import Auditor

from . import crypto

Status = Literal["pending", "running", "done", "error"]

# A sentinel pushed onto a job's queue to signal "no more events".
_DONE = object()


@dataclass
class Job:
    id: str
    url: str
    sealed_key: bytes                       # encrypted; decrypted only at run time
    status: Status = "pending"
    logs: list[str] = field(default_factory=list)
    report_path: str | None = None
    error: str | None = None
    created_at: float = field(default_factory=time.time)
    # Async fan-out for SSE. Populated lazily by the streaming endpoint.
    _queue: "asyncio.Queue | None" = None
    _loop: "asyncio.AbstractEventLoop | None" = None

    def emit(self, line: str) -> None:
        """Append a log line and push it to any live SSE subscriber.

        Called from the scan worker thread, so hand-off to the event loop must
        be thread-safe.
        """
        self.logs.append(line)
        if self._queue is not None and self._loop is not None:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, line)

    def finish(self, sentinel: object) -> None:
        if self._queue is not None and self._loop is not None:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, sentinel)


class _StreamingAuditor(Auditor):
    """The real Auditor, but with `_log` redirected to a Job's event stream
    instead of stdout. No scanning behaviour is changed."""

    def __init__(self, config: ScanConfig, job: Job) -> None:
        super().__init__(config)
        self._job = job

    def _log(self, msg: str) -> None:  # noqa: D401 - overrides base logging sink
        self._job.emit(msg)


class JobRegistry:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def create(self, url: str, api_key: str) -> Job:
        job = Job(id=uuid.uuid4().hex, url=url, sealed_key=crypto.seal(api_key))
        with self._lock:
            self._jobs[job.id] = job
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def attach_stream(self, job: Job) -> "asyncio.Queue":
        """Bind the current running loop + a fresh queue for SSE delivery."""
        job._loop = asyncio.get_running_loop()
        job._queue = asyncio.Queue()
        # Replay anything already logged before the client connected.
        for line in job.logs:
            job._queue.put_nowait(line)
        return job._queue


DONE = _DONE


def _build_config(job: Job) -> ScanConfig:
    """A safe, web-appropriate config for a single-target scan."""
    report_dir = Path(tempfile.gettempdir()) / "sec_audit_reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = str(report_dir / f"{job.id}.html")

    cfg = ScanConfig()
    cfg.report_path = report_path
    # No shared state between concurrent web scans.
    cfg.history_enabled = False
    # OOB needs a public callback host we don't have in the web flow.
    cfg.oob_enabled = False
    return cfg


def run_job(job: Job) -> None:
    """Execute the scan on a worker thread. Blocking by design."""
    job.status = "running"
    key = crypto.unseal(job.sealed_key)  # plaintext only inside this scope
    try:
        cfg = _build_config(job)
        cfg.api_key_override = key
        auditor = _StreamingAuditor(cfg, job)
        auditor.run([job.url])
        job.report_path = cfg.report_path
        job.status = "done"
        job.emit("__STATUS__:done")
    except Exception as exc:  # surface any failure to the UI
        job.status = "error"
        job.error = str(exc)
        job.emit(f"__STATUS__:error:{exc}")
    finally:
        # Best-effort scrub of the plaintext key from this frame.
        key = "\0" * len(key)
        del key
        job.finish(_DONE)


registry = JobRegistry()
