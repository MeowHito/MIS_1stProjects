from conftest import FakeResponse, FakeClient, static_client

from security_audit.scanners import (
    check_security_headers,
    check_cors_policy,
    check_information_disclosure,
    check_well_known,
)

URL = "https://example.com"


# -- security headers ---------------------------------------------------------

def test_missing_headers_are_flagged():
    client = static_client(text="<html></html>", headers={})
    findings = check_security_headers(client, URL)
    issues = " ".join(f.issue for f in findings)
    assert "HSTS" in issues
    assert "CSP" in issues


def test_present_headers_not_flagged():
    headers = {
        "Strict-Transport-Security": "max-age=63072000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    findings = check_security_headers(static_client(headers=headers), URL)
    assert findings == []


def test_x_powered_by_disclosure():
    client = static_client(headers={
        "Strict-Transport-Security": "x", "Content-Security-Policy": "x",
        "X-Frame-Options": "x", "X-Content-Type-Options": "x",
        "Referrer-Policy": "x", "Permissions-Policy": "x",
        "X-Powered-By": "PHP/8.1.0",
    })
    findings = check_security_headers(client, URL)
    assert any("X-Powered-By" in f.issue for f in findings)


# -- CORS ---------------------------------------------------------------------

def test_cors_wildcard_flagged():
    def handler(url, **kw):
        return FakeResponse(headers={"Access-Control-Allow-Origin": "*"})
    findings = check_cors_policy(FakeClient(handler), URL)
    assert findings and "all origins" in findings[0].issue


def test_cors_reflects_origin_is_high():
    def handler(url, **kw):
        origin = kw.get("headers", {}).get("Origin", "")
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
        })
    findings = check_cors_policy(FakeClient(handler), URL)
    assert findings and findings[0].severity == "High"


def test_cors_ok_when_absent():
    assert check_cors_policy(static_client(headers={}), URL) == []


# -- information disclosure ---------------------------------------------------

def test_sensitive_file_exposed():
    def handler(url, **kw):
        if url.endswith("/.env"):
            return FakeResponse("SECRET_KEY=abc\n", 200,
                                {"Content-Type": "text/plain"})
        return FakeResponse("<html>page</html>", 200, {"Content-Type": "text/html"})
    findings = check_information_disclosure(FakeClient(handler), URL)
    assert any("/.env" in f.issue for f in findings)


# -- well-known files ---------------------------------------------------------

def test_missing_security_txt_is_info():
    findings = check_well_known(static_client(text="<html></html>",
                                              headers={"Content-Type": "text/html"}), URL)
    assert any("security.txt" in f.issue for f in findings)


def test_robots_discloses_sensitive_paths():
    def handler(url, **kw):
        if url.endswith("/robots.txt"):
            return FakeResponse("User-agent: *\nDisallow: /admin/\nDisallow: /public/",
                                200, {"Content-Type": "text/plain"})
        if "security.txt" in url:
            return FakeResponse("Contact: mailto:x@y.z", 200,
                                {"Content-Type": "text/plain"})
        return FakeResponse("<html></html>", 200, {"Content-Type": "text/html"})
    findings = check_well_known(FakeClient(handler), URL)
    robots = [f for f in findings if "robots.txt" in f.issue]
    assert robots and "/admin/" in robots[0].evidence
    assert "/public/" not in robots[0].evidence  # not sensitive-looking
