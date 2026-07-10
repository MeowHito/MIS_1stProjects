"""Tech-stack fingerprinting.

Detects server software and common JS libraries (with versions where possible)
from response headers and HTML. The output feeds the CVE correlation engine.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# name -> regex with an optional version capture group, applied to script srcs / html.
_JS_LIB_PATTERNS = {
    "jquery": re.compile(r"jquery[-.]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.I),
    "bootstrap": re.compile(r"bootstrap[-.]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.(?:js|css)", re.I),
    "angular": re.compile(r"angular[-.]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.I),
    "react": re.compile(r"react(?:-dom)?[-.@]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.I),
    "vue": re.compile(r"vue[-.@]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.I),
    "lodash": re.compile(r"lodash[-.]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.I),
    "moment": re.compile(r"moment[-.]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.I),
}

# Header value -> (product, cpe vendor:product) for CVE lookup keyword building.
_SERVER_PATTERNS = {
    "nginx": re.compile(r"nginx/?(\d+\.\d+(?:\.\d+)?)?", re.I),
    "apache": re.compile(r"apache/?(\d+\.\d+(?:\.\d+)?)?", re.I),
    "openresty": re.compile(r"openresty/?(\d+\.\d+(?:\.\d+)?)?", re.I),
    "iis": re.compile(r"microsoft-iis/?(\d+\.\d+)?", re.I),
    "php": re.compile(r"php/?(\d+\.\d+(?:\.\d+)?)?", re.I),
    "express": re.compile(r"express", re.I),
}


def fingerprint(response, html: str) -> list[dict]:
    """Return a list of detected technologies: {name, version, source}."""
    techs: dict[str, dict] = {}
    headers = response.headers if response is not None else {}

    def add(name, version, source):
        key = name.lower()
        cur = techs.get(key)
        if cur is None or (version and not cur.get("version")):
            techs[key] = {"name": name, "version": version or "", "source": source}

    server = headers.get("Server", "")
    powered = headers.get("X-Powered-By", "")
    for blob, src in ((server, "Server header"), (powered, "X-Powered-By header")):
        for name, pat in _SERVER_PATTERNS.items():
            m = pat.search(blob)
            if m:
                add(name, m.group(1) if m.groups() else "", src)

    # Framework hints from other headers.
    if "X-Drupal-Cache" in headers or "x-generator" in {k.lower() for k in headers}:
        add("drupal", "", "response header")
    if headers.get("X-Powered-By", "").lower().startswith("asp.net"):
        add("asp.net", "", "X-Powered-By header")

    # JS libraries from the HTML (script srcs + inline references).
    for name, pat in _JS_LIB_PATTERNS.items():
        m = pat.search(html or "")
        if m:
            add(name, m.group(1) if m.groups() else "", "HTML/script")

    # Generic meta generator tag.
    gen = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
        html or "",
        re.I,
    )
    if gen:
        add(gen.group(1).split()[0], "", "meta generator")

    return list(techs.values())


def hostname_of(url: str) -> str:
    return urlparse(url).hostname or url
