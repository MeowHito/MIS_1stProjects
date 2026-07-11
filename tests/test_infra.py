"""Tests for HttpClient scope/budget, auth, remediation, and OOB collaborator."""

import pytest

from security_audit.http_client import HttpClient, OutOfScopeError, RequestBudgetError
from security_audit.auth import Authenticator, SessionState, parse_kv
from security_audit.config import ScanConfig
from security_audit import remediation, oob
from security_audit.models import Finding


# -- HttpClient scope + budget -----------------------------------------------

def test_scope_allows_target_and_subdomains():
    c = HttpClient("ua", 5, scope_hosts={"example.com"})
    assert c._in_scope("https://example.com/x")
    assert c._in_scope("https://api.example.com/x")
    assert not c._in_scope("https://evil.com/x")


def test_out_of_scope_request_raises():
    c = HttpClient("ua", 5, scope_hosts={"example.com"})
    with pytest.raises(OutOfScopeError):
        c.get("https://evil.com/")


def test_request_budget_enforced():
    c = HttpClient("ua", 5, max_requests=2, scope_hosts=None)
    c.request_count = 2
    with pytest.raises(RequestBudgetError):
        c._guard("https://example.com/")


def test_max_rps_tightens_delay():
    c = HttpClient("ua", 5, delay=0.1, max_rps=2)  # 2 rps => 0.5s min
    assert c.delay == 0.5


# -- Authenticator ------------------------------------------------------------

def test_parse_kv():
    assert parse_kv(["Authorization: Bearer xyz"]) == {"Authorization": "Bearer xyz"}
    assert parse_kv(["k=v"], sep="=") == {"k": "v"}


class _FakeSession:
    def __init__(self):
        self.headers = {}
        self.cookies = _CookieJar()


class _CookieJar(list):
    def set(self, name, value):
        self.append(type("C", (), {"name": name, "value": value})())


class _FakeClient:
    def __init__(self):
        self.session = _FakeSession()

    def post(self, url, **kw):
        # Server sets a session cookie on login.
        self.session.cookies.set("SESSION", "abc123")
        return type("R", (), {"status_code": 200, "text": "Welcome back"})()


def test_authenticator_static_and_form_login():
    cfg = ScanConfig(
        auth_bearer="tok",
        auth_cookies={"pref": "1"},
        login_url="https://x/login",
        login_data={"user": "a", "pass": "b"},
        login_success_text="Welcome",
    )
    client = _FakeClient()
    state = Authenticator(cfg).establish(client)
    assert state.logged_in
    assert client.session.headers["Authorization"] == "Bearer tok"
    assert state.cookies.get("SESSION") == "abc123"


def test_authenticator_disabled_when_no_creds():
    assert not Authenticator(ScanConfig()).enabled()


def test_session_state_apply():
    state = SessionState(cookies={"a": "1"}, headers={"H": "v"})
    client = _FakeClient()
    state.apply_to(client)
    assert client.session.headers["H"] == "v"


# -- Remediation --------------------------------------------------------------

def test_remediation_attaches_fix():
    findings = [
        Finding(issue="x", severity="High", category="SQL Injection"),
        Finding(issue="y", severity="Medium", category="Security Headers"),
    ]
    remediation.enrich(findings, llm=None, enabled=True)
    assert "parameterized" in findings[0].meta["fix"]
    assert findings[0].meta["fix_lang"] == "python"
    assert "add_header" in findings[1].meta["fix"]


def test_remediation_unknown_category_gets_default():
    f = Finding(issue="x", severity="Low", category="Mystery")
    remediation.enrich([f])
    assert f.meta["fix"]


def test_remediation_disabled_is_noop():
    f = Finding(issue="x", severity="Low", category="SQL Injection")
    remediation.enrich([f], enabled=False)
    assert "fix" not in f.meta


# -- OOB collaborator ---------------------------------------------------------

def test_oob_records_callback():
    collab = oob.OOBCollaborator(host="127.0.0.1", port=0)
    token = collab.new_token()
    assert not collab.was_hit(token)
    # Simulate a callback directly against the hit set (no real socket needed).
    collab.hits.add(token)
    assert collab.was_hit(token)
    assert collab.payload_url(token).endswith(token)
