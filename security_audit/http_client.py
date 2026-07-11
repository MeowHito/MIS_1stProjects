"""Shared, polite HTTP client with rate limiting and scope enforcement."""

from __future__ import annotations

import time
from urllib.parse import urlparse

import requests


class OutOfScopeError(Exception):
    """Raised when a request targets a host outside the authorized scope."""


class RequestBudgetError(Exception):
    """Raised when the per-client request budget is exhausted."""


class HttpClient:
    def __init__(
        self,
        user_agent: str,
        timeout: float,
        delay: float = 0.0,
        max_rps: float = 0.0,
        max_requests: int = 0,
        scope_hosts: set[str] | None = None,
    ) -> None:
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.timeout = timeout
        # Politeness: enforce both a fixed inter-request delay and an optional
        # requests-per-second ceiling; the stricter of the two wins.
        self.delay = delay
        if max_rps and max_rps > 0:
            self.delay = max(self.delay, 1.0 / max_rps)
        self.max_requests = max_requests
        self.scope_hosts = {h.lower() for h in scope_hosts} if scope_hosts else None
        self.request_count = 0
        self._last_request = 0.0

    # -- scope + budget ----------------------------------------------------
    def set_scope(self, hosts: set[str] | None) -> None:
        self.scope_hosts = {h.lower() for h in hosts} if hosts else None

    def _in_scope(self, url: str) -> bool:
        if not self.scope_hosts:
            return True
        host = (urlparse(url).hostname or "").lower()
        if host in self.scope_hosts:
            return True
        # Allow subdomains of any in-scope host.
        return any(host == h or host.endswith("." + h) for h in self.scope_hosts)

    def _guard(self, url: str) -> None:
        if not self._in_scope(url):
            raise OutOfScopeError(f"{urlparse(url).hostname} is outside the authorized scope")
        if self.max_requests and self.request_count >= self.max_requests:
            raise RequestBudgetError(
                f"request budget of {self.max_requests} exhausted"
            )

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        elapsed = time.monotonic() - self._last_request
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self._last_request = time.monotonic()

    def _prepare(self, url: str) -> None:
        self._guard(url)
        self._throttle()
        self.request_count += 1

    # -- verbs -------------------------------------------------------------
    def get(self, url: str, **kwargs):
        self._prepare(url)
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        return self.session.get(url, **kwargs)

    def head(self, url: str, **kwargs):
        self._prepare(url)
        kwargs.setdefault("timeout", self.timeout)
        return self.session.head(url, **kwargs)

    def post(self, url: str, **kwargs):
        self._prepare(url)
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        return self.session.post(url, **kwargs)
