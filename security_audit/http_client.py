"""Shared, polite HTTP client."""

from __future__ import annotations

import time

import requests


class HttpClient:
    def __init__(self, user_agent: str, timeout: float, delay: float = 0.0) -> None:
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.timeout = timeout
        self.delay = delay
        self._last_request = 0.0

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        elapsed = time.monotonic() - self._last_request
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self._last_request = time.monotonic()

    def get(self, url: str, **kwargs):
        self._throttle()
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        return self.session.get(url, **kwargs)

    def head(self, url: str, **kwargs):
        self._throttle()
        kwargs.setdefault("timeout", self.timeout)
        return self.session.head(url, **kwargs)
