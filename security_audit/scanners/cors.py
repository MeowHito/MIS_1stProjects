"""CORS policy checks."""

from __future__ import annotations

from ..models import Finding

CATEGORY = "CORS Policy"


def check_cors_policy(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    probe_origin = "https://evil.example.com"
    try:
        r = client.get(url, headers={"Origin": probe_origin})
    except Exception:
        return findings

    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()

    if acao == "*":
        findings.append(
            Finding(
                issue="CORS allows all origins (*)",
                severity="Medium" if acac != "true" else "High",
                category=CATEGORY,
                impact="Any site can read cross-origin responses"
                + (" with credentials" if acac == "true" else ""),
                recommendation="Restrict Access-Control-Allow-Origin to trusted origins",
                location=url,
                confidence=0.9,
                source="active",
                evidence=f"ACAO=*, ACAC={acac or 'unset'}",
            )
        )
    elif acao and probe_origin in acao:
        findings.append(
            Finding(
                issue="CORS reflects an arbitrary Origin",
                severity="High",
                category=CATEGORY,
                impact="Attacker-controlled origins are trusted",
                recommendation="Validate Origin against an allowlist",
                location=url,
                confidence=0.9,
                source="active",
                evidence=f"Reflected Origin -> ACAO={acao}, ACAC={acac or 'unset'}",
            )
        )
    return findings
