"""Shared test doubles.

A tiny fake HTTP layer lets the scanners and agent detectors be tested against
canned responses — no network, deterministic, fast.
"""

from __future__ import annotations

from requests.structures import CaseInsensitiveDict


class FakeResponse:
    def __init__(self, text="", status_code=200, headers=None, url="", cookies=None):
        self.text = text
        self.status_code = status_code
        self.headers = CaseInsensitiveDict(headers or {})
        self.url = url
        self.cookies = cookies or []

    @property
    def content(self) -> bytes:
        return self.text.encode("utf-8", "replace")


class FakeClient:
    """Serves responses from a routing function.

    ``handler(url, **kwargs) -> FakeResponse`` (or None to 404). Records every
    requested URL in ``self.requests`` for assertions.
    """

    def __init__(self, handler):
        self._handler = handler
        self.requests: list[str] = []

    def _serve(self, url, **kwargs):
        self.requests.append(url)
        resp = self._handler(url, **kwargs)
        return resp if resp is not None else FakeResponse("Not Found", status_code=404)

    def get(self, url, **kwargs):
        return self._serve(url, **kwargs)

    def head(self, url, **kwargs):
        return self._serve(url, **kwargs)

    def post(self, url, **kwargs):
        return self._serve(url, **kwargs)


def static_client(text="", status_code=200, headers=None):
    """A client that returns the same response for every request."""
    return FakeClient(lambda url, **kw: FakeResponse(text, status_code, headers, url))
