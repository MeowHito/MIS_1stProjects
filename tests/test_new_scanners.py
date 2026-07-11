from conftest import FakeResponse, FakeClient, static_client

from security_audit.scanners import (
    check_host_header,
    check_subdomain_takeover,
    check_jwt,
)
from security_audit.scanners import subdomain_takeover, jwt_scan

URL = "https://example.com"


# -- host header injection ----------------------------------------------------

def test_host_header_reflection_flagged():
    def handler(url, **kw):
        evil = kw.get("headers", {}).get("Host") or kw.get("headers", {}).get("X-Forwarded-Host")
        body = f'<a href="https://{evil}/reset">reset</a>' if evil else "<a>none</a>"
        return FakeResponse(body, 200, {})
    findings = check_host_header(FakeClient(handler), URL)
    assert findings and findings[0].category == "Host Header Injection"


def test_host_header_no_reflection_clean():
    findings = check_host_header(static_client(text="<a href='/local'>x</a>"), URL)
    assert findings == []


# -- subdomain takeover -------------------------------------------------------

def test_takeover_fingerprint_match():
    assert subdomain_takeover.match_fingerprint("NoSuchBucket error") == "AWS S3"
    assert subdomain_takeover.match_fingerprint("There isn't a GitHub Pages site here") == "GitHub Pages"
    assert subdomain_takeover.match_fingerprint("totally normal page") == ""


def test_takeover_scanner_flags_dangling_service():
    client = static_client(text="<html>NoSuchBucket</html>")
    findings = check_subdomain_takeover(client, URL)
    assert findings and findings[0].meta["provider"] == "AWS S3"


# -- JWT ----------------------------------------------------------------------

def _make_jwt(header_alg, payload, secret=None):
    import base64, hashlib, hmac, json

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    signing_input = f"{b64({'alg': header_alg, 'typ': 'JWT'})}.{b64(payload)}"
    if secret is None:
        sig = ""
    else:
        digest = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
        sig = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return f"{signing_input}.{sig}"


def test_jwt_decode_and_alg_none():
    token = _make_jwt("none", {"user": "admin"})
    issues = jwt_scan.analyze_token(token)
    assert any("none" in i["issue"].lower() for i in issues)


def test_jwt_weak_secret_cracked():
    token = _make_jwt("HS256", {"user": "x"}, secret="secret")
    assert jwt_scan.crack_hmac_secret(token) == "secret"
    issues = jwt_scan.analyze_token(token)
    assert any("weak" in i["issue"].lower() for i in issues)


def test_jwt_strong_secret_not_cracked():
    token = _make_jwt("HS256", {"user": "x"}, secret="d8f3!kQ2z-VERY-random-9182y")
    assert jwt_scan.crack_hmac_secret(token) == ""


def test_jwt_scanner_finds_token_in_body():
    token = _make_jwt("none", {"user": "admin"})
    client = static_client(text=f"var t = '{token}';")
    findings = check_jwt(client, URL)
    assert findings and findings[0].category == "JWT Security"
