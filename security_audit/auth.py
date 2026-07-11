"""Authenticated scanning.

Establishes a logged-in session so every downstream check — headers, crawler,
injection agent, IDOR — runs against the authenticated attack surface, which is
usually where the interesting bugs live. Supports three credential styles that
can be combined:

  * static cookies / headers / bearer token, and
  * automated form login (POST credentials, capture the session cookie).

The captured session is distilled into a ``SessionState`` so it can be copied
onto every per-worker HTTP client during a parallel scan without logging in
again. A second identity can be supplied to confirm IDOR across accounts.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SessionState:
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    logged_in: bool = False
    detail: str = ""

    def apply_to(self, client) -> None:
        """Seed a client's session with these cookies + headers."""
        for k, v in self.cookies.items():
            client.session.cookies.set(k, v)
        if self.headers:
            client.session.headers.update(self.headers)


def parse_kv(items: list[str], sep: str = ":") -> dict[str, str]:
    """Parse ["K: V", ...] or ["k=v", ...] pairs into a dict."""
    out: dict[str, str] = {}
    for item in items or []:
        if sep not in item:
            continue
        k, v = item.split(sep, 1)
        out[k.strip()] = v.strip()
    return out


class Authenticator:
    def __init__(self, config) -> None:
        self.config = config

    def enabled(self) -> bool:
        c = self.config
        return bool(
            c.auth_cookies or c.auth_headers or c.auth_bearer or c.login_url
        )

    def establish(self, client) -> SessionState:
        """Authenticate ``client`` and return the resulting session state.

        Order: apply static creds first (they may be needed to reach the login
        form), then perform form login if configured.
        """
        c = self.config
        state = SessionState()

        # 1. Static cookies / headers / bearer.
        state.cookies.update(c.auth_cookies or {})
        state.headers.update(c.auth_headers or {})
        if c.auth_bearer:
            state.headers["Authorization"] = f"Bearer {c.auth_bearer}"
        state.apply_to(client)
        if state.cookies or state.headers:
            state.logged_in = True
            state.detail = "static credentials applied"

        # 2. Automated form login.
        if c.login_url and c.login_data:
            try:
                r = client.post(c.login_url, data=c.login_data)
            except Exception as exc:
                state.detail = f"login request failed: {exc}"
                return state
            ok = True
            if c.login_success_text:
                ok = c.login_success_text in r.text
            # Capture whatever cookies the server set on the shared session.
            for cookie in client.session.cookies:
                state.cookies[cookie.name] = cookie.value
            if ok and (state.cookies or r.status_code < 400):
                state.logged_in = True
                state.detail = f"form login OK (HTTP {r.status_code})"
            else:
                state.logged_in = False
                state.detail = f"form login may have failed (HTTP {r.status_code})"
        return state

    def second_identity(self, client) -> SessionState | None:
        """Optional second account used to confirm IDOR across users."""
        c = self.config
        if not (c.idor_second_cookies or (c.login_url and c.idor_second_login_data)):
            return None
        state = SessionState()
        state.cookies.update(c.idor_second_cookies or {})
        state.apply_to(client)
        if c.login_url and c.idor_second_login_data:
            try:
                client.post(c.login_url, data=c.idor_second_login_data)
                for cookie in client.session.cookies:
                    state.cookies[cookie.name] = cookie.value
            except Exception:
                return None
        state.logged_in = bool(state.cookies)
        return state
