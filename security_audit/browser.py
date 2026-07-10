"""Headless-browser DOM-XSS + SPA support (feature 2, optional).

Uses Playwright to render pages with a real JS engine so we can:
  * catch alert()/confirm()/prompt() that only fire after client-side execution
    (true DOM-based XSS, invisible to raw-HTML matching), and
  * follow SPA routes (History API / hash routes) that share one server URL.

Playwright is optional. If it (or its browser binaries) isn't installed, this
module reports itself unavailable and the scan continues without it.

Install:  pip install playwright  &&  python -m playwright install chromium
"""

from __future__ import annotations

import random
import string
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

from .models import Finding


def _marker() -> str:
    return "dz" + "".join(random.choices(string.ascii_lowercase, k=6))


def _set_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[param] = value
    return urlunparse(parsed._replace(query=urlencode(query)))


def is_available() -> tuple[bool, str]:
    try:
        import playwright  # noqa: F401
        from playwright.sync_api import sync_playwright  # noqa: F401
    except Exception as exc:
        return False, f"playwright not installed ({exc})"
    return True, ""


class BrowserEngine:
    """Renders pages and detects dialog-triggering DOM XSS."""

    # DOM-XSS payloads that must *execute* (not merely reflect) to fire a dialog.
    DOM_PAYLOADS = [
        "<img src=x onerror=alert('{m}')>",
        "<svg/onload=alert('{m}')>",
        "\"><script>alert('{m}')</script>",
    ]

    def __init__(self, config) -> None:
        self.config = config

    def scan(self, base_url: str, endpoints) -> list[Finding]:
        ok, reason = is_available()
        if not ok:
            return []
        try:
            return self._scan_impl(base_url, endpoints)
        except Exception:
            return []

    def _scan_impl(self, base_url: str, endpoints) -> list[Finding]:
        from playwright.sync_api import sync_playwright

        findings: list[Finding] = []
        # Build a param worklist from crawled endpoints (+ a generic fallback).
        worklist: list[tuple[str, str]] = []
        for ep in endpoints:
            for p in ep.params:
                worklist.append((ep.url, p))
        if not worklist:
            worklist = [(base_url, "q")]
        worklist = worklist[:15]

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(user_agent=self.config.user_agent)
            page = context.new_page()

            fired: dict[str, str] = {}

            def on_dialog(dialog):
                fired["message"] = dialog.message
                try:
                    dialog.dismiss()
                except Exception:
                    pass

            page.on("dialog", on_dialog)

            for url, param in worklist:
                for tmpl in self.DOM_PAYLOADS:
                    m = _marker()
                    fired.clear()
                    test_url = _set_param(url, param, tmpl.format(m=m))
                    try:
                        page.goto(test_url, timeout=int(self.config.timeout * 1000),
                                  wait_until="networkidle")
                        page.wait_for_timeout(300)
                    except Exception:
                        continue
                    if fired.get("message") == m:
                        findings.append(
                            Finding(
                                issue="DOM-based / executed XSS: injected script fired a dialog",
                                severity="Critical",
                                category="XSS Vulnerabilities",
                                impact="Arbitrary JavaScript executes in the victim's browser",
                                recommendation="Encode output, avoid sinks like innerHTML/eval, add CSP",
                                location=f"{url} (param: {param})",
                                confidence=0.95,
                                source="browser",
                                validation="confirmed",
                                evidence=f"alert('{m}') fired after render",
                                meta={"param": param, "engine": "playwright"},
                            )
                        )
                        break  # one confirmation per param is enough
            browser.close()
        return findings

    def discover_spa_routes(self, base_url: str) -> list[str]:
        """Best-effort: collect in-app links a rendered SPA exposes."""
        ok, _ = is_available()
        if not ok:
            return []
        try:
            from playwright.sync_api import sync_playwright

            routes: set[str] = set()
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_context(
                    user_agent=self.config.user_agent
                ).new_page()
                page.goto(base_url, timeout=int(self.config.timeout * 1000),
                          wait_until="networkidle")
                hrefs = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)"
                )
                host = urlparse(base_url).netloc
                for h in hrefs:
                    if urlparse(h).netloc == host:
                        routes.add(h)
                browser.close()
            return sorted(routes)
        except Exception:
            return []
