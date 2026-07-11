"""JSON Web Token (JWT) weakness checks.

Finds JWTs in Set-Cookie values, the active session, and response bodies, then
inspects them for the classic failures: ``alg:none``, HMAC signed with a
guessable secret, expired-but-accepted tokens, and sensitive data baked into the
(unencrypted) payload.

The decode/verify helpers are pure so they can be unit-tested without a server.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time

from ..models import Finding

CATEGORY = "JWT Security"

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")

# Secrets worth trying against HS256 tokens; a hit means the signing key is
# trivially guessable and any token can be forged.
COMMON_SECRETS = [
    "secret", "password", "123456", "changeme", "jwt", "key", "admin",
    "secretkey", "your-256-bit-secret", "test", "supersecret", "qwerty",
]

_SENSITIVE_CLAIMS = ("password", "passwd", "secret", "ssn", "credit", "card",
                     "api_key", "apikey", "private")


def _b64url_decode(seg: str) -> bytes:
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg.encode("ascii"))


def decode_jwt(token: str) -> dict | None:
    """Return {header, payload, signing_input, signature} or None if malformed."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None
    return {
        "header": header,
        "payload": payload,
        "signing_input": f"{parts[0]}.{parts[1]}".encode("ascii"),
        "signature": parts[2],
    }


_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def crack_hmac_secret(token: str, secrets: list[str] | None = None) -> str:
    """Return the secret if an HS* token is signed with a known-weak key, else ''."""
    decoded = decode_jwt(token)
    if not decoded:
        return ""
    alg = str(decoded["header"].get("alg", "")).upper()
    digest = _HMAC_ALGS.get(alg)
    if not digest:
        return ""
    try:
        want = _b64url_decode(decoded["signature"])
    except Exception:
        return ""
    for secret in (secrets or COMMON_SECRETS):
        got = hmac.new(secret.encode(), decoded["signing_input"], digest).digest()
        if hmac.compare_digest(got, want):
            return secret
    return ""


def analyze_token(token: str) -> list[dict]:
    """Return a list of weakness dicts {issue, severity, detail} for one token."""
    decoded = decode_jwt(token)
    if not decoded:
        return []
    issues: list[dict] = []
    alg = str(decoded["header"].get("alg", "")).lower()
    payload = decoded["payload"]

    if alg == "none":
        issues.append({
            "issue": "JWT accepts the 'none' algorithm (unsigned tokens)",
            "severity": "Critical",
            "detail": "alg=none — tokens can be forged with no signature",
        })

    secret = crack_hmac_secret(token)
    if secret:
        issues.append({
            "issue": "JWT signed with a weak, guessable HMAC secret",
            "severity": "Critical",
            "detail": f"HMAC secret cracked: {secret!r} — any token can be forged",
        })

    exp = payload.get("exp")
    if isinstance(exp, (int, float)) and exp < time.time():
        issues.append({
            "issue": "Expired JWT presented / accepted",
            "severity": "Low",
            "detail": f"exp={int(exp)} is in the past",
        })

    hits = [k for k in payload if any(s in str(k).lower() for s in _SENSITIVE_CLAIMS)]
    if hits:
        issues.append({
            "issue": "Sensitive data stored in JWT payload",
            "severity": "Low",
            "detail": f"payload claims are only base64-encoded, not encrypted: {hits}",
        })
    return issues


def _collect_tokens(client, url: str) -> list[str]:
    tokens: set[str] = set()
    try:
        r = client.get(url)
        tokens.update(_JWT_RE.findall(r.text or ""))
    except Exception:
        r = None
    # Session cookies (includes anything set by authentication).
    try:
        for cookie in client.session.cookies:
            if cookie.value and _JWT_RE.fullmatch(cookie.value):
                tokens.add(cookie.value)
    except Exception:
        pass
    if r is not None:
        for cookie in getattr(r, "cookies", []) or []:
            val = getattr(cookie, "value", "")
            if val and _JWT_RE.fullmatch(val):
                tokens.add(val)
    return list(tokens)


def check_jwt(client, url: str) -> list[Finding]:
    findings: list[Finding] = []
    for token in _collect_tokens(client, url):
        for w in analyze_token(token):
            findings.append(
                Finding(
                    issue=w["issue"],
                    severity=w["severity"],
                    category=CATEGORY,
                    impact="Authentication can be bypassed or user data exposed via the token",
                    recommendation="Pin a strong algorithm (e.g. RS256), reject alg=none, use a "
                    "256-bit+ secret for HMAC, verify exp/aud/iss, and keep secrets out of the payload",
                    location=url,
                    confidence=0.8 if w["severity"] == "Critical" else 0.6,
                    source="active",
                    evidence=w["detail"],
                    meta={"token_prefix": token[:16] + "..."},
                )
            )
    return findings
