"""Agentic, adaptive pentest + PoC validation (features 1 and 5).

Instead of firing a fixed payload list, the agent observes each response and
decides what to try next — a small ReAct-style loop. When an OpenAI key is
available the LLM drives payload selection and the confirmation verdict; without
a key the agent falls back to a solid deterministic probe set so the tool still
works offline.

A separate validation pass re-tests each candidate finding with an unambiguous
marker to confirm it and drop false positives (the README's known weak spot).
"""

from __future__ import annotations

import random
import re
import string
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

from .models import Finding, Endpoint

SQL_ERROR_SIGNATURES = [
    "sql syntax",
    "mysql_fetch",
    "you have an error in your sql",
    "ora-0",
    "postgresql",
    "sqlite_",
    "unclosed quotation mark",
    "odbc sql server driver",
    "warning: pg_",
    "supplied argument is not a valid mysql",
]

# Deterministic seed payloads the agent starts from before adapting.
XSS_SEEDS = [
    "<svg/onload=alert(1)>",
    '"><img src=x onerror=alert(1)>',
    "<script>alert(1)</script>",
]
SQLI_SEEDS = ["'", "' OR '1'='1", "1' AND '1'='2", "1 OR 1=1"]


def _marker() -> str:
    return "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=6))


def _set_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[param] = value
    new_q = urlencode(query)
    return urlunparse(parsed._replace(query=new_q))


def _reflected_unescaped(marker_payload: str, marker: str, body: str) -> bool:
    """True if the payload appears with its angle brackets intact (unescaped)."""
    if marker not in body:
        return False
    # If the raw dangerous chars survive next to the marker, it's likely injectable.
    idx = body.find(marker)
    window = body[max(0, idx - 40) : idx + 60]
    return ("<" in marker_payload and "<" in window) or ("onerror" in window) or (
        "onload" in window
    )


class PentestAgent:
    def __init__(self, client, llm, config) -> None:
        self.client = client
        self.llm = llm
        self.config = config

    # -- public ------------------------------------------------------------
    def run(self, base_url: str, endpoints: list[Endpoint]) -> list[Finding]:
        findings: list[Finding] = []
        targets = self._select_targets(base_url, endpoints)
        for url, param in targets:
            try:
                findings.extend(self._probe_param(url, param))
            except Exception:
                continue
        # Validate everything active/agent-sourced to cut false positives.
        if self.config.validate_findings:
            for f in findings:
                self._validate(f)
        return findings

    def _select_targets(self, base_url: str, endpoints: list[Endpoint]) -> list[tuple[str, str]]:
        targets: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def add(url: str, param: str):
            key = (urlparse(url).path, param)
            if key not in seen:
                seen.add(key)
                targets.append((url, param))

        for ep in endpoints:
            for p in ep.params:
                add(ep.url, p)
            for form in ep.forms:
                if form.get("method", "GET") == "GET":
                    for name in form.get("inputs", []):
                        add(form["action"], name)
        # Always give the base URL a generic probe param, like the original tool.
        if not targets:
            add(base_url, "q")
            add(base_url, "id")
        return targets[: getattr(self.config, "agent_max_targets", 12)]

    # -- per-parameter probing --------------------------------------------
    def _probe_param(self, url: str, param: str) -> list[Finding]:
        try:
            baseline = self.client.get(_set_param(url, param, _marker()))
        except Exception:
            return []
        baseline_body = baseline.text
        baseline_len = len(baseline_body)

        findings: list[Finding] = []
        xss = self._probe_xss(url, param, baseline_body)
        if xss:
            findings.append(xss)
        sqli = self._probe_sqli(url, param, baseline_len)
        if sqli:
            findings.append(sqli)
        return findings

    def _probe_xss(self, url: str, param: str, baseline_body: str) -> Finding | None:
        history: list[dict] = []
        seeds = list(XSS_SEEDS)
        for step in range(self.config.agent_max_steps):
            marker = _marker()
            if step < len(seeds):
                payload = marker + seeds[step]
            else:
                payload = self._agent_next_payload("xss", url, param, history, marker)
                if not payload:
                    break
                payload = marker + payload if marker not in payload else payload
            try:
                r = self.client.get(_set_param(url, param, payload))
            except Exception:
                break
            reflected = marker in r.text
            unescaped = _reflected_unescaped(payload, marker, r.text)
            history.append(
                {"payload": payload, "reflected": reflected, "unescaped": unescaped,
                 "status": r.status_code}
            )
            if unescaped:
                return Finding(
                    issue="Reflected XSS: payload reflected without output encoding",
                    severity="High",
                    category="XSS Vulnerabilities",
                    impact="Attacker-controlled script can execute in the victim's browser",
                    recommendation="Context-aware output encoding + Content-Security-Policy",
                    location=f"{url} (param: {param})",
                    confidence=0.7,
                    source="agent",
                    evidence=f"payload={payload!r} reflected unescaped",
                    meta={"param": param, "steps": len(history)},
                )
        return None

    def _probe_sqli(self, url: str, param: str, baseline_len: int) -> Finding | None:
        history: list[dict] = []
        seeds = list(SQLI_SEEDS)
        for step in range(self.config.agent_max_steps):
            if step < len(seeds):
                payload = seeds[step]
            else:
                m = _marker()
                payload = self._agent_next_payload("sqli", url, param, history, m)
                if not payload:
                    break
            try:
                r = self.client.get(_set_param(url, param, payload))
            except Exception:
                break
            body = r.text.lower()
            err = next((s for s in SQL_ERROR_SIGNATURES if s in body), "")
            len_delta = abs(len(r.text) - baseline_len)
            history.append(
                {"payload": payload, "error": err, "len_delta": len_delta,
                 "status": r.status_code}
            )
            if err:
                return Finding(
                    issue="SQL injection: database error triggered by injected input",
                    severity="Critical",
                    category="SQL Injection",
                    impact="Database contents may be read or modified",
                    recommendation="Use parameterized queries / prepared statements",
                    location=f"{url} (param: {param})",
                    confidence=0.75,
                    source="agent",
                    evidence=f"payload={payload!r} -> error signature {err!r}",
                    meta={"param": param, "steps": len(history)},
                )
        return None

    # -- LLM policy --------------------------------------------------------
    def _agent_next_payload(
        self, vuln: str, url: str, param: str, history: list[dict], marker: str
    ) -> str:
        if not (self.config.agent_enabled and self.llm.available):
            return ""
        system = (
            "You are an authorized web-app pentest agent. You are testing a single "
            "GET parameter for a specific vulnerability class on a target the user "
            "owns. Given the history of attempts and observations, propose ONE next "
            "payload most likely to confirm the issue. Prefer minimal, high-signal "
            "payloads. Do not explain."
        )
        prompt = (
            f"Vulnerability class: {vuln}\n"
            f"URL: {url}\nParameter: {param}\n"
            f"Unique marker to embed so reflection is detectable: {marker}\n"
            f"Attempt history (payload -> observation): {history}\n"
            'Return JSON: {"payload": "<next payload string>", "reason": "<short>"}'
        )
        data = self.llm.chat_json(prompt, system=system, max_tokens=200)
        payload = (data or {}).get("payload", "")
        return payload if isinstance(payload, str) else ""

    # -- PoC validation (feature 5) ---------------------------------------
    def _validate(self, finding: Finding) -> None:
        if finding.source not in ("agent", "active"):
            return
        param = finding.meta.get("param")
        loc = finding.location.split(" ")[0]
        if not param or not loc.startswith("http"):
            return

        if finding.category == "XSS Vulnerabilities":
            marker = _marker()
            payload = f"{marker}<svg/onload=alert(1)>"
            try:
                r = self.client.get(_set_param(loc, param, payload))
            except Exception:
                return
            if _reflected_unescaped(payload, marker, r.text):
                finding.validation = "confirmed"
                finding.confidence = min(0.95, finding.confidence + 0.2)
                finding.evidence += " | validated: marker reflected unescaped"
            else:
                finding.validation = "false_positive"
                finding.confidence = max(0.1, finding.confidence - 0.4)

        elif finding.category == "SQL Injection":
            # Boolean differential: a TRUE clause vs a FALSE clause should differ.
            try:
                t = self.client.get(_set_param(loc, param, "1' OR '1'='1"))
                fbody = self.client.get(_set_param(loc, param, "1' AND '1'='2"))
            except Exception:
                return
            has_error = any(s in (t.text.lower()) for s in SQL_ERROR_SIGNATURES)
            differs = abs(len(t.text) - len(fbody.text)) > 40
            if has_error or differs:
                finding.validation = "confirmed"
                finding.confidence = min(0.95, finding.confidence + 0.15)
                finding.evidence += " | validated: boolean/error differential"
            else:
                finding.validation = "false_positive"
                finding.confidence = max(0.1, finding.confidence - 0.3)
