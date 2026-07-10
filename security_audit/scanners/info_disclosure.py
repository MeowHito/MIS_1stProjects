"""Information-disclosure checks (sensitive files, directory listing)."""

from __future__ import annotations

from ..models import Finding

CATEGORY = "Information Disclosure"

SENSITIVE_PATHS = [
    "/.git/config",
    "/.env",
    "/wp-config.php.bak",
    "/config.php.bak",
    "/.DS_Store",
    "/phpinfo.php",
    "/backup.sql",
    "/database.sql",
    "/server-status",
    "/.svn/entries",
]

# Content signatures that confirm the file is real (not a soft-404 HTML page).
SIGNATURES = {
    "/.git/config": "[core]",
    "/.env": "=",
    "/.DS_Store": "Bud1",
    "/server-status": "Apache Server Status",
}


def check_information_disclosure(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    base = url.rstrip("/")

    for path in SENSITIVE_PATHS:
        try:
            r = client.get(base + path)
        except Exception:
            continue
        if r.status_code != 200 or not r.content:
            continue
        # Reduce false positives: a real config file is not served as text/html
        # and, when we have a signature, must contain it.
        ctype = r.headers.get("Content-Type", "").lower()
        looks_like_page = "text/html" in ctype
        sig = SIGNATURES.get(path)
        confident = (sig and sig in r.text) or (not looks_like_page)
        findings.append(
            Finding(
                issue=f"Sensitive path returned 200: {path}",
                severity="High" if confident else "Medium",
                category=CATEGORY,
                impact="Confidential information may be exposed",
                recommendation=f"Block or remove access to {path}",
                location=base + path,
                confidence=0.85 if confident else 0.4,
                source="active",
                evidence=f"HTTP 200, {len(r.content)} bytes, {ctype or 'unknown type'}",
            )
        )

    try:
        r = client.get(url)
        if "Index of /" in r.text or "Directory Listing For" in r.text:
            findings.append(
                Finding(
                    issue="Directory listing enabled",
                    severity="Medium",
                    category=CATEGORY,
                    impact="File structure exposed to attackers",
                    recommendation="Disable auto-indexing in the web server",
                    location=url,
                    confidence=0.9,
                    source="active",
                )
            )
    except Exception:
        pass
    return findings
