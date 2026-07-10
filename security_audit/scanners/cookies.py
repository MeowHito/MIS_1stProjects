"""Cookie security checks."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models import Finding

CATEGORY = "Cookie Security"


def check_cookie_security(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        r = client.get(url)
    except Exception:
        return findings

    is_https = urlparse(url).scheme == "https"
    for cookie in r.cookies:
        if is_https and not cookie.secure:
            findings.append(
                Finding(
                    issue=f'Cookie "{cookie.name}" missing Secure flag',
                    severity="Medium",
                    category=CATEGORY,
                    impact="Cookie may be sent over insecure connections",
                    recommendation="Set the Secure attribute on all cookies",
                    location=url,
                    confidence=0.95,
                    evidence=cookie.name,
                )
            )
        # requests exposes HttpOnly / SameSite via _rest.
        rest = {k.lower(): v for k, v in (cookie._rest or {}).items()}
        if "httponly" not in rest:
            findings.append(
                Finding(
                    issue=f'Cookie "{cookie.name}" missing HttpOnly flag',
                    severity="Medium",
                    category=CATEGORY,
                    impact="Cookie is readable by JavaScript (XSS theft risk)",
                    recommendation="Set HttpOnly on session cookies",
                    location=url,
                    confidence=0.9,
                    evidence=cookie.name,
                )
            )
        if "samesite" not in rest:
            findings.append(
                Finding(
                    issue=f'Cookie "{cookie.name}" missing SameSite attribute',
                    severity="Low",
                    category=CATEGORY,
                    impact="Cookie sent on cross-site requests (CSRF risk)",
                    recommendation="Set SameSite=Lax or Strict",
                    location=url,
                    confidence=0.85,
                    evidence=cookie.name,
                )
            )
    return findings
