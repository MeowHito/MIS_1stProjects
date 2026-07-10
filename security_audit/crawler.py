"""Auto-crawler + attack-surface mapping (feature 3).

Spiders a target within the same host, extracts links, forms and their inputs,
and records query parameters. Uses only the standard library HTML parser so no
extra dependency is required. Also does light SPA support: it scans inline
scripts for fetch()/axios/route-like string literals to surface API endpoints
that a plain-HTML crawl would miss.
"""

from __future__ import annotations

import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urldefrag, parse_qs

from .models import Endpoint


class _LinkFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts_src: list[str] = []
        self._cur_form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "link" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts_src.append(a["src"])
        elif tag == "form":
            self._cur_form = {
                "action": a.get("action", ""),
                "method": (a.get("method", "GET") or "GET").upper(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select") and self._cur_form is not None:
            name = a.get("name")
            if name:
                self._cur_form["inputs"].append(name)

    def handle_endtag(self, tag):
        if tag == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None


# Rough patterns for endpoints referenced from JS (SPA support).
_JS_ENDPOINT_RE = re.compile(
    r"""(?:fetch|axios\.\w+|\.get|\.post|\.put|\.delete|url\s*[:=])\s*\(?\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)
_JS_PATH_RE = re.compile(r"""['"`](/[A-Za-z0-9_\-/]{2,}(?:\?[^'"`]*)?)['"`]""")


class Crawler:
    def __init__(self, client, config) -> None:
        self.client = client
        self.config = config

    def _same_host(self, base: str, candidate: str) -> bool:
        if not self.config.same_host_only:
            return True
        return urlparse(base).netloc == urlparse(candidate).netloc

    def crawl(self, start_url: str) -> list[Endpoint]:
        seen: set[str] = set()
        endpoints: dict[str, Endpoint] = {}
        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        base_host = start_url

        while queue and len(seen) < self.config.max_pages:
            url, depth = queue.popleft()
            url = urldefrag(url)[0]
            if url in seen or depth > self.config.max_depth:
                continue
            seen.add(url)

            try:
                r = self.client.get(url)
            except Exception:
                continue

            ctype = r.headers.get("Content-Type", "")
            ep = endpoints.setdefault(url, Endpoint(url=url))
            ep.status = r.status_code
            ep.content_type = ctype
            ep.params = sorted(parse_qs(urlparse(url).query).keys())

            if "text/html" not in ctype and "javascript" not in ctype:
                continue

            parser = _LinkFormParser()
            try:
                parser.feed(r.text)
            except Exception:
                pass

            # Record forms as part of this endpoint's surface.
            for form in parser.forms:
                action = urljoin(url, form["action"]) if form["action"] else url
                ep.forms.append(
                    {"action": action, "method": form["method"], "inputs": form["inputs"]}
                )
                # A form target is itself an endpoint worth listing.
                form_ep = endpoints.setdefault(action, Endpoint(url=action))
                form_ep.method = form["method"]
                for name in form["inputs"]:
                    if name not in form_ep.params:
                        form_ep.params.append(name)

            # Discover endpoints referenced from inline JS (SPA / XHR).
            for m in _JS_ENDPOINT_RE.finditer(r.text):
                self._note_js_endpoint(url, m.group(1), endpoints)
            for m in _JS_PATH_RE.finditer(r.text):
                self._note_js_endpoint(url, m.group(1), endpoints)

            # Enqueue same-host links.
            for href in parser.links:
                nxt = urljoin(url, href)
                if nxt.startswith(("http://", "https://")) and self._same_host(
                    base_host, nxt
                ):
                    if urldefrag(nxt)[0] not in seen:
                        queue.append((nxt, depth + 1))

        return list(endpoints.values())

    def _note_js_endpoint(self, base: str, ref: str, endpoints: dict) -> None:
        if not ref or ref.startswith(("data:", "mailto:", "javascript:", "#")):
            return
        full = urljoin(base, ref)
        if not full.startswith(("http://", "https://")):
            return
        if not self._same_host(base, full):
            return
        full = urldefrag(full)[0]
        ep = endpoints.setdefault(full, Endpoint(url=full))
        params = sorted(parse_qs(urlparse(full).query).keys())
        for p in params:
            if p not in ep.params:
                ep.params.append(p)


def parameterized_endpoints(endpoints: list[Endpoint]) -> list[Endpoint]:
    """Endpoints that actually carry inputs (worth active testing)."""
    out = []
    for ep in endpoints:
        if ep.params or any(f["inputs"] for f in ep.forms):
            out.append(ep)
    return out
