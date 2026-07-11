"""Finding taxonomy: CWE + OWASP Top 10 (2021) classification.

Maps each finding category to a stable CWE id and OWASP Top 10 2021 bucket so
the report and the SARIF/JSON exports carry the standard identifiers auditors,
compliance reviewers, and code-scanning dashboards expect. The mapping is
deterministic (no network, no LLM), so it is cheap and fully testable.
"""

from __future__ import annotations

from typing import Any

# category -> (cwe_id, cwe_name, owasp_id, owasp_name)
_MAP: dict[str, tuple[str, str, str, str]] = {
    "XSS Vulnerabilities": (
        "CWE-79", "Improper Neutralization of Input During Web Page Generation",
        "A03:2021", "Injection",
    ),
    "SQL Injection": (
        "CWE-89", "Improper Neutralization of Special Elements used in an SQL Command",
        "A03:2021", "Injection",
    ),
    "Command Injection": (
        "CWE-78", "Improper Neutralization of Special Elements used in an OS Command",
        "A03:2021", "Injection",
    ),
    "Path Traversal": (
        "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory",
        "A01:2021", "Broken Access Control",
    ),
    "Open Redirect / SSRF": (
        "CWE-601", "URL Redirection to Untrusted Site / Server-Side Request Forgery",
        "A10:2021", "Server-Side Request Forgery",
    ),
    "Server-Side Template Injection": (
        "CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine",
        "A03:2021", "Injection",
    ),
    "XML External Entity (XXE)": (
        "CWE-611", "Improper Restriction of XML External Entity Reference",
        "A05:2021", "Security Misconfiguration",
    ),
    "Insecure Direct Object Reference (IDOR)": (
        "CWE-639", "Authorization Bypass Through User-Controlled Key",
        "A01:2021", "Broken Access Control",
    ),
    "Security Headers": (
        "CWE-693", "Protection Mechanism Failure",
        "A05:2021", "Security Misconfiguration",
    ),
    "SSL/TLS Security": (
        "CWE-326", "Inadequate Encryption Strength",
        "A02:2021", "Cryptographic Failures",
    ),
    "Cookie Security": (
        "CWE-614", "Sensitive Cookie Without 'Secure'/'HttpOnly' Attribute",
        "A05:2021", "Security Misconfiguration",
    ),
    "Information Disclosure": (
        "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor",
        "A01:2021", "Broken Access Control",
    ),
    "CORS Policy": (
        "CWE-942", "Permissive Cross-domain Policy with Untrusted Domains",
        "A05:2021", "Security Misconfiguration",
    ),
    "Discovery & Well-Known Files": (
        "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor",
        "A05:2021", "Security Misconfiguration",
    ),
    "Known Vulnerabilities (CVE)": (
        "CWE-1035", "Using Components with Known Vulnerabilities",
        "A06:2021", "Vulnerable and Outdated Components",
    ),
    "Host Header Injection": (
        "CWE-644", "Improper Neutralization of HTTP Headers for Scripting Syntax",
        "A03:2021", "Injection",
    ),
    "Subdomain Takeover": (
        "CWE-350", "Reliance on Reverse DNS Resolution for a Security-Critical Action",
        "A05:2021", "Security Misconfiguration",
    ),
    "JWT Security": (
        "CWE-347", "Improper Verification of Cryptographic Signature",
        "A02:2021", "Cryptographic Failures",
    ),
}

# Fallback for any category not explicitly mapped.
_DEFAULT = (
    "CWE-693", "Protection Mechanism Failure",
    "A05:2021", "Security Misconfiguration",
)


def classify(category: str) -> dict[str, str]:
    """Return CWE/OWASP identifiers for a finding category."""
    cwe_id, cwe_name, owasp_id, owasp_name = _MAP.get(category, _DEFAULT)
    return {
        "cwe": cwe_id,
        "cwe_name": cwe_name,
        "owasp": owasp_id,
        "owasp_name": owasp_name,
    }


def annotate(finding: Any) -> Any:
    """Populate a Finding's ``meta`` with CWE/OWASP tags in place.

    Category-based tags are only filled where the producer did not already set
    a more specific value (e.g. a CVE finding may carry its own CWE).
    """
    tags = classify(finding.category)
    for key, value in tags.items():
        finding.meta.setdefault(key, value)
    return finding
