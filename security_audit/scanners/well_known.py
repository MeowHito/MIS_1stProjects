"""Well-known files and discovery endpoints.

Checks for standard files that either improve security posture when present
(``/.well-known/security.txt``) or widen the mapped attack surface when they
expose paths (``robots.txt``, ``sitemap.xml``). Findings here are mostly
Info/Low — the value is coverage and the extra endpoints they surface.
"""

from __future__ import annotations

import re

from ..models import Finding

CATEGORY = "Discovery & Well-Known Files"


def _disallowed_paths(robots_text: str) -> list[str]:
    paths: list[str] = []
    for line in robots_text.splitlines():
        line = line.strip()
        if line.lower().startswith("disallow:"):
            path = line.split(":", 1)[1].strip()
            if path and path != "/":
                paths.append(path)
    return paths


def check_well_known(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    base = url.rstrip("/")

    # 1. security.txt — a *good* signal; absence is a soft, informational note.
    security_txt = None
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = client.get(base + path)
        except Exception:
            continue
        if r.status_code == 200 and "text/html" not in r.headers.get("Content-Type", "").lower():
            security_txt = base + path
            break
    if not security_txt:
        findings.append(
            Finding(
                issue="No security.txt vulnerability-disclosure policy published",
                severity="Info",
                category=CATEGORY,
                impact="Researchers have no documented channel to report issues",
                recommendation="Publish /.well-known/security.txt (RFC 9116)",
                location=base + "/.well-known/security.txt",
                confidence=0.9,
                source="active",
            )
        )

    # 2. robots.txt — disallowed paths often point at sensitive areas.
    try:
        r = client.get(base + "/robots.txt")
    except Exception:
        r = None
    if r is not None and r.status_code == 200 and "text/html" not in r.headers.get(
        "Content-Type", ""
    ).lower():
        disallowed = _disallowed_paths(r.text)
        interesting = [
            p
            for p in disallowed
            if re.search(r"admin|login|backup|api|config|private|internal|secret", p, re.I)
        ]
        if interesting:
            findings.append(
                Finding(
                    issue="robots.txt discloses sensitive-looking paths",
                    severity="Low",
                    category=CATEGORY,
                    impact="Attackers get a curated list of paths worth probing",
                    recommendation="Do not rely on robots.txt to hide sensitive areas; "
                    "protect them with authentication instead",
                    location=base + "/robots.txt",
                    confidence=0.7,
                    source="active",
                    evidence="Disallowed: " + ", ".join(interesting[:10]),
                    meta={"disallowed": disallowed[:50]},
                )
            )

    # 3. sitemap.xml — informational; broadens the crawl surface.
    try:
        r = client.get(base + "/sitemap.xml")
    except Exception:
        r = None
    if r is not None and r.status_code == 200 and "<urlset" in r.text.lower():
        count = r.text.lower().count("<loc>")
        findings.append(
            Finding(
                issue="sitemap.xml is publicly accessible",
                severity="Info",
                category=CATEGORY,
                impact="Enumerates site URLs; expands the mapped attack surface",
                recommendation="Expected for public sites — ensure it lists no private URLs",
                location=base + "/sitemap.xml",
                confidence=0.9,
                source="active",
                evidence=f"{count} URL(s) listed",
            )
        )

    return findings
