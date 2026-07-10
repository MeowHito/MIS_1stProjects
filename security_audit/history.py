"""Security-posture history + regression detection (feature 6).

Persists every scan to SQLite, exposes a per-target score time-series for the
report, and diffs the current scan against the previous one to flag regressions
(new findings, score drops) — suitable for gating a CI/CD pipeline.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone

from .models import TargetResult, calculate_security_score, severity_counts


class HistoryStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                score INTEGER NOT NULL,
                total INTEGER NOT NULL,
                critical INTEGER NOT NULL,
                high INTEGER NOT NULL,
                medium INTEGER NOT NULL,
                low INTEGER NOT NULL,
                info INTEGER NOT NULL,
                fingerprints TEXT NOT NULL DEFAULT '[]'
            )
            """
        )
        self._conn.commit()

    @staticmethod
    def _finding_key(f) -> str:
        return f"{f.category}|{f.issue}|{f.location}"

    def previous(self, target: str) -> sqlite3.Row | None:
        cur = self._conn.execute(
            "SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        )
        return cur.fetchone()

    def timeseries(self, target: str) -> list[dict]:
        cur = self._conn.execute(
            "SELECT scanned_at, score, total, critical, high FROM scans "
            "WHERE target = ? ORDER BY id ASC",
            (target,),
        )
        return [dict(r) for r in cur.fetchall()]

    def detect_regression(self, result: TargetResult) -> dict:
        """Compare against the last stored scan for this target."""
        prev = self.previous(result.url)
        counts = severity_counts(result.findings)
        score = calculate_security_score(result.findings)
        if prev is None:
            return {
                "baseline": True,
                "score": score,
                "score_delta": 0,
                "regressed": False,
                "new_findings": len(result.findings),
                "resolved_findings": 0,
                "message": "First scan on record — establishing baseline.",
            }

        score_delta = score - prev["score"]
        prev_total = prev["total"]
        new_count = max(0, len(result.findings) - prev_total)
        resolved = max(0, prev_total - len(result.findings))
        regressed = score_delta < 0 or counts["Critical"] > prev["critical"]
        return {
            "baseline": False,
            "score": score,
            "prev_score": prev["score"],
            "score_delta": score_delta,
            "regressed": regressed,
            "new_findings": new_count,
            "resolved_findings": resolved,
            "prev_scanned_at": prev["scanned_at"],
            "message": (
                f"Score {'dropped' if score_delta < 0 else 'changed'} by "
                f"{score_delta:+d} vs previous scan on {prev['scanned_at'][:10]}."
            ),
        }

    def save(self, result: TargetResult) -> None:
        counts = severity_counts(result.findings)
        score = calculate_security_score(result.findings)
        self._conn.execute(
            """
            INSERT INTO scans
              (target, scanned_at, score, total, critical, high, medium, low, info, fingerprints)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.url,
                result.scanned_at or datetime.now(timezone.utc).isoformat(),
                score,
                len(result.findings),
                counts["Critical"],
                counts["High"],
                counts["Medium"],
                counts["Low"],
                counts["Info"],
                json.dumps(result.technologies),
            ),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
