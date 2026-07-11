from conftest import FakeResponse, FakeClient

from security_audit.agent import PentestAgent, Target, _reflected_unescaped
from security_audit.config import ScanConfig
from security_audit import injection


def _q(url, param):
    return Target(url, param, "GET", "query")


class _NoLLM:
    available = False
    disabled_reason = "test"

    def chat_json(self, *a, **k):
        return {}


def _agent(client):
    return PentestAgent(client, _NoLLM(), ScanConfig(validate_findings=False))


def test_reflected_unescaped_detects_live_payload():
    marker = "zqabc123"
    body = f"<div>{marker}<svg/onload=alert(1)></div>"
    assert _reflected_unescaped(marker + "<svg/onload=alert(1)>", marker, body)


def test_reflected_unescaped_ignores_encoded_output():
    # Brackets are HTML-encoded and nothing dangerous survives near the marker.
    marker = "zqabc123"
    body = f"value is {marker}&lt;svg&gt; end"
    assert not _reflected_unescaped(marker + "<svg>", marker, body)


def test_open_redirect_probe_flags_vulnerable_param():
    host = injection.CANARY_HOST

    def handler(url, **kw):
        if host in url:
            return FakeResponse("", 302, {"Location": f"https://{host}/"})
        return FakeResponse("<html>home</html>", 200, {})

    finding = _agent(FakeClient(handler))._probe_open_redirect(
        _q("https://example.com/go?next=1", "next")
    )
    assert finding is not None
    assert finding.category == "Open Redirect / SSRF"


def test_open_redirect_probe_skips_non_url_param():
    called = FakeClient(lambda url, **kw: FakeResponse("", 200))
    assert _agent(called)._probe_open_redirect(_q("https://x/y?name=1", "name")) is None
    assert called.requests == []  # never touched the network


def test_traversal_probe_flags_leaked_passwd():
    def handler(url, **kw):
        if "etc" in url.lower() or "passwd" in url.lower():
            return FakeResponse("root:x:0:0:root:/root:/bin/bash\n", 200, {})
        return FakeResponse("normal page", 200, {})

    finding = _agent(FakeClient(handler))._probe_traversal(
        _q("https://example.com/read?file=a", "file"), "normal page"
    )
    assert finding is not None
    assert finding.severity == "Critical"


def test_ssti_probe_flags_evaluated_expression():
    from security_audit import injection
    product = injection.SSTI_A * injection.SSTI_B

    def handler(url, **kw):
        # Simulate a template engine: echo the marker followed by the product.
        if "%7B%7B" in url or "{{" in url or "*" in url:
            # Extract marker (the "zq......" token before the payload).
            import re
            m = re.search(r"zq[a-z0-9]{6}", url)
            if m:
                return FakeResponse(f"Hello {m.group()}{product}!", 200, {})
        return FakeResponse("plain", 200, {})

    finding = _agent(FakeClient(handler))._probe_ssti(
        _q("https://example.com/render?name=x", "name")
    )
    assert finding is not None
    assert finding.category == "Server-Side Template Injection"


def test_idor_probe_signals_on_adjacent_id():
    def handler(url, **kw):
        if "id=41" in url:
            return FakeResponse("Order 41 for Alice " + "a" * 200, 200, {})
        if "id=42" in url:  # the current object
            return FakeResponse("Order 42 for Bob " + "b" * 200, 200, {})
        if "id=43" in url:
            return FakeResponse("Order 43 for Carol " + "c" * 200, 200, {})
        return FakeResponse("home", 200, {})

    finding = _agent(FakeClient(handler))._probe_idor(
        _q("https://example.com/order?id=42", "id")
    )
    assert finding is not None
    assert finding.meta.get("manual_review") is True


def test_idor_probe_skips_non_numeric():
    called = FakeClient(lambda url, **kw: FakeResponse("x", 200))
    assert _agent(called)._probe_idor(_q("https://x/y?id=abc", "id")) is None


def test_xxe_probe_flags_file_leak():
    def handler(url, **kw):
        body = kw.get("data", "")
        if "file:///etc/passwd" in body:
            return FakeResponse("root:x:0:0:root:/root:/bin/bash", 200, {})
        return FakeResponse("ok", 200, {})

    finding = _agent(FakeClient(handler))._probe_xxe("https://example.com/api")
    assert finding is not None
    assert finding.severity == "Critical"


def test_ssti_probe_fuzzes_post_form_body():
    import re
    product = injection.SSTI_A * injection.SSTI_B

    def handler(url, **kw):
        # Reads the payload from the POST form body, not the query string.
        val = (kw.get("data") or {}).get("comment", "")
        m = re.search(r"zq[a-z0-9]{6}", val)
        if m and "{{" in val:
            return FakeResponse(f"posted {m.group()}{product}", 200, {})
        return FakeResponse("plain", 200, {})

    tgt = Target("https://example.com/comment", "comment", "POST", "form")
    finding = _agent(FakeClient(handler))._probe_ssti(tgt)
    assert finding is not None
    assert finding.meta["method"] == "POST" and finding.meta["kind"] == "form"


def test_json_body_target_sends_json():
    seen = {}

    def handler(url, **kw):
        seen["json"] = kw.get("json")
        return FakeResponse("ok", 200, {})

    tgt = Target("https://example.com/api/user", "name", "POST", "json")
    _agent(FakeClient(handler))._send(tgt, "value123")
    assert seen["json"] == {"name": "value123"}


class _FakeOOB:
    def __init__(self):
        self.hits = set()
        self._n = 0

    def new_token(self):
        self._n += 1
        return f"tok{self._n}"

    def payload_url(self, token):
        return f"http://oob.test/{token}"

    def was_hit(self, token):
        return token in self.hits


def test_oob_blind_ssrf_confirmed_on_callback():
    import re
    from urllib.parse import unquote
    oob = _FakeOOB()

    def handler(url, **kw):
        # Simulate the server calling back to our collaborator (payload URL is
        # percent-encoded inside the query string).
        m = re.search(r"tok\d+", unquote(url))
        if m:
            oob.hits.add(m.group(0))
        return FakeResponse("ok", 200, {})

    cfg = ScanConfig(validate_findings=False)
    cfg.oob_wait = 0
    agent = PentestAgent(FakeClient(handler), _NoLLM(), cfg, oob=oob)
    agent._oob_probe(Target("https://x/go?next=1", "next", "GET", "query"), allow_rce=False)
    findings = []
    agent._resolve_oob(findings)
    assert any(f.issue.startswith("Blind SSRF") for f in findings)
    assert all(f.validation == "confirmed" for f in findings)


def test_oob_no_callback_yields_nothing():
    oob = _FakeOOB()
    cfg = ScanConfig(validate_findings=False)
    cfg.oob_wait = 0
    agent = PentestAgent(
        FakeClient(lambda url, **kw: FakeResponse("ok", 200)), _NoLLM(), cfg, oob=oob
    )
    agent._oob_probe(Target("https://x/go?url=1", "url", "GET", "query"), allow_rce=True)
    findings = []
    agent._resolve_oob(findings)
    assert findings == []  # no callback => no finding
