"""SSL/TLS configuration checks."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

from ..models import Finding

CATEGORY = "SSL/TLS Security"


def check_ssl_tls(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return [
            Finding(
                issue="Website not served over HTTPS",
                severity="Critical",
                category=CATEGORY,
                impact="All traffic is plaintext and can be intercepted",
                recommendation="Serve the site over HTTPS with a valid certificate",
                location=url,
                confidence=1.0,
            )
        ]

    hostname = parsed.hostname
    port = parsed.port or 443
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                if version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                    findings.append(
                        Finding(
                            issue=f"Insecure TLS version negotiated: {version}",
                            severity="High",
                            category=CATEGORY,
                            impact="Outdated encryption with known weaknesses",
                            recommendation="Require TLS 1.2 or TLS 1.3",
                            location=url,
                            confidence=0.95,
                            evidence=version,
                        )
                    )
                if cipher and ("RC4" in cipher[0] or "DES" in cipher[0]):
                    findings.append(
                        Finding(
                            issue=f"Weak cipher suite: {cipher[0]}",
                            severity="High",
                            category=CATEGORY,
                            impact="Encryption can be broken by attackers",
                            recommendation="Use AES-GCM or ChaCha20 cipher suites",
                            location=url,
                            confidence=0.9,
                            evidence=str(cipher),
                        )
                    )
                if cert and cert.get("notAfter"):
                    not_after = datetime.strptime(
                        cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                    )
                    days_left = (not_after - datetime.now()).days
                    if days_left < 0:
                        findings.append(
                            Finding(
                                issue="SSL certificate has expired",
                                severity="Critical",
                                category=CATEGORY,
                                impact="Browsers reject the connection; MITM risk",
                                recommendation="Renew the SSL certificate immediately",
                                location=url,
                                confidence=1.0,
                                evidence=f"notAfter={cert['notAfter']}",
                            )
                        )
                    elif days_left < 30:
                        findings.append(
                            Finding(
                                issue=f"SSL certificate expires in {days_left} days",
                                severity="High",
                                category=CATEGORY,
                                impact="Imminent service interruption",
                                recommendation="Renew the SSL certificate",
                                location=url,
                                confidence=0.95,
                                evidence=f"notAfter={cert['notAfter']}",
                            )
                        )
    except ssl.SSLError as exc:
        findings.append(
            Finding(
                issue=f"SSL/TLS error: {exc}",
                severity="High",
                category=CATEGORY,
                impact="Certificate or configuration problem detected",
                recommendation="Review the SSL/TLS configuration",
                location=url,
                confidence=0.7,
            )
        )
    except Exception:
        # Network hiccup / non-TLS port: not a finding by itself.
        pass
    return findings
