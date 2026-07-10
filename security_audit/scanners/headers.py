"""Security header checks."""

from __future__ import annotations

from ..models import Finding

CATEGORY = "Security Headers"

CRITICAL_HEADERS = {
    "Strict-Transport-Security": (
        "Missing HSTS - website vulnerable to protocol-downgrade / MITM",
        "High",
        "Attackers can force plaintext connections and intercept traffic",
    ),
    "Content-Security-Policy": (
        "Missing CSP - weaker defense against XSS and data injection",
        "High",
        "Injected scripts run without a policy backstop",
    ),
    "X-Frame-Options": (
        "Missing X-Frame-Options - vulnerable to clickjacking",
        "Medium",
        "The site can be framed by a malicious page",
    ),
    "X-Content-Type-Options": (
        "Missing X-Content-Type-Options - MIME sniffing possible",
        "Medium",
        "Browsers may reinterpret response content types",
    ),
    "Referrer-Policy": (
        "Missing Referrer-Policy - may leak sensitive URLs",
        "Low",
        "URL paths/parameters may be sent to third parties",
    ),
    "Permissions-Policy": (
        "Missing Permissions-Policy - browser features unrestricted",
        "Low",
        "Powerful browser features remain enabled by default",
    ),
}


def check_security_headers(client, url: str) -> list[Finding]:
    try:
        r = client.get(url)
    except Exception as exc:
        return [
            Finding(
                issue=f"Error checking headers: {exc}",
                severity="High",
                category=CATEGORY,
                impact="Unable to verify header security",
                recommendation="Check URL validity and connectivity",
                location=url,
                confidence=0.9,
            )
        ]

    headers = r.headers
    findings: list[Finding] = []
    for header, (issue, severity, impact) in CRITICAL_HEADERS.items():
        if header not in headers:
            findings.append(
                Finding(
                    issue=issue,
                    severity=severity,
                    category=CATEGORY,
                    impact=impact,
                    recommendation=f"Add the {header} response header",
                    location=url,
                    confidence=0.95,
                    evidence=f"Header '{header}' absent from response",
                )
            )

    if "X-Powered-By" in headers:
        findings.append(
            Finding(
                issue=f"X-Powered-By exposed: {headers['X-Powered-By']}",
                severity="Low",
                category=CATEGORY,
                impact="Technology stack disclosed to attackers",
                recommendation="Remove the X-Powered-By header",
                location=url,
                confidence=0.99,
                evidence=headers["X-Powered-By"],
                meta={"tech_hint": headers["X-Powered-By"]},
            )
        )
    if "Server" in headers:
        findings.append(
            Finding(
                issue=f"Server header exposed: {headers['Server']}",
                severity="Info",
                category=CATEGORY,
                impact="Server software/version disclosed",
                recommendation="Hide or genericize the Server header",
                location=url,
                confidence=0.99,
                evidence=headers["Server"],
                meta={"tech_hint": headers["Server"]},
            )
        )
    return findings
