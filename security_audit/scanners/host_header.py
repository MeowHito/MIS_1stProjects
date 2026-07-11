"""Host header injection checks.

Sends a poisoned ``Host`` (and ``X-Forwarded-Host``) and looks for the attacker
value reflected into an absolute URL — a link, a redirect ``Location``, or a
canonical tag. That reflection is what enables password-reset poisoning, cache
poisoning, and open-redirect-style attacks.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ..models import Finding

CATEGORY = "Host Header Injection"
_EVIL = "evil-hijack.example"


def _reflects_host(body: str, location: str, evil: str) -> bool:
    if location:
        host = urlparse(location if "//" in location else "//" + location).hostname or ""
        if host == evil:
            return True
    if not body:
        return False
    # Reflected inside an absolute URL (href/src/action/canonical), not just as
    # loose text — that is what makes it exploitable.
    return bool(re.search(rf"https?://{re.escape(evil)}", body))


def check_host_header(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    orig_host = urlparse(url).hostname or ""

    for header in ("Host", "X-Forwarded-Host"):
        try:
            r = client.get(url, headers={header: _EVIL}, allow_redirects=False)
        except Exception:
            continue
        location = r.headers.get("Location", "")
        if _reflects_host(r.text, location, _EVIL):
            findings.append(
                Finding(
                    issue=f"Host header injection: poisoned {header} reflected in an absolute URL",
                    severity="Medium",
                    category=CATEGORY,
                    impact="Enables password-reset poisoning, cache poisoning, and redirects "
                    "to attacker-controlled hosts",
                    recommendation="Validate the Host header against an allowlist of expected "
                    "domains; build absolute URLs from a fixed, configured base",
                    location=url,
                    confidence=0.6,
                    source="active",
                    evidence=f"{header}: {_EVIL} -> reflected as {_EVIL} "
                    f"(expected {orig_host})",
                    meta={"header": header},
                )
            )
    return findings
