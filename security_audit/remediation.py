"""Remediation-as-code.

Turns each finding's advice into a concrete, copy-pasteable fix — a config block
or code snippet — instead of a vague sentence. A deterministic static library
covers every finding category so this works with no API key; when an LLM is
available the top findings get a tailored snippet on top.
"""

from __future__ import annotations

from .models import Finding

# category -> (language, snippet)
_FIXES: dict[str, tuple[str, str]] = {
    "Security Headers": (
        "nginx",
        "add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;\n"
        "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
        "add_header Permissions-Policy \"geolocation=(), camera=(), microphone=()\" always;",
    ),
    "SSL/TLS Security": (
        "nginx",
        "listen 443 ssl http2;\n"
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';\n"
        "ssl_prefer_server_ciphers on;\n"
        "# Redirect all HTTP to HTTPS:\n"
        "server { listen 80; return 301 https://$host$request_uri; }",
    ),
    "Cookie Security": (
        "http",
        "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Strict; Path=/",
    ),
    "CORS Policy": (
        "python",
        "ALLOWED = {\"https://app.example.com\"}\n"
        "origin = request.headers.get(\"Origin\")\n"
        "if origin in ALLOWED:\n"
        "    resp.headers[\"Access-Control-Allow-Origin\"] = origin\n"
        "    resp.headers[\"Vary\"] = \"Origin\"  # never reflect arbitrary origins",
    ),
    "Information Disclosure": (
        "nginx",
        "location ~ /\\.(git|env|svn|DS_Store)|\\.(bak|sql|old)$ { deny all; return 404; }\n"
        "autoindex off;\nserver_tokens off;",
    ),
    "Discovery & Well-Known Files": (
        "text",
        "# /.well-known/security.txt (RFC 9116)\n"
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-01-01T00:00:00Z\n"
        "Preferred-Languages: en, th",
    ),
    "XSS Vulnerabilities": (
        "python",
        "from markupsafe import escape\n"
        "return f\"<div>{escape(user_input)}</div>\"  # context-aware output encoding\n"
        "# Plus a strict CSP: default-src 'self'; script-src 'self'",
    ),
    "SQL Injection": (
        "python",
        "cur.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))  # parameterized\n"
        "# Never build SQL with string concatenation / f-strings.",
    ),
    "Command Injection": (
        "python",
        "import subprocess\n"
        "subprocess.run([\"ping\", \"-c\", \"1\", host], shell=False, check=True)\n"
        "# Pass an argument list, never a shell string; validate `host` against an allowlist.",
    ),
    "Path Traversal": (
        "python",
        "import os\nBASE = \"/srv/files\"\n"
        "path = os.path.realpath(os.path.join(BASE, user_path))\n"
        "if not path.startswith(BASE + os.sep):\n    abort(403)",
    ),
    "Open Redirect / SSRF": (
        "python",
        "from urllib.parse import urlparse\n"
        "ALLOWED_HOSTS = {\"app.example.com\"}\n"
        "if urlparse(target).hostname not in ALLOWED_HOSTS:\n    abort(400)\n"
        "# For SSRF also block internal ranges (169.254/16, 10/8, 127/8, metadata IPs).",
    ),
    "Server-Side Template Injection": (
        "python",
        "from jinja2 import Environment, select_autoescape\n"
        "env = Environment(autoescape=select_autoescape())\n"
        "template = env.get_template(\"page.html\")  # fixed template\n"
        "return template.render(data=user_input)     # user input is DATA, never the template",
    ),
    "XML External Entity (XXE)": (
        "python",
        "import defusedxml.ElementTree as ET  # safe by default\n"
        "tree = ET.fromstring(xml_bytes)\n"
        "# Or with lxml: etree.XMLParser(resolve_entities=False, no_network=True)",
    ),
    "Insecure Direct Object Reference (IDOR)": (
        "python",
        "obj = Order.query.get_or_404(order_id)\n"
        "if obj.owner_id != current_user.id:\n    abort(403)  # per-object authorization",
    ),
    "Host Header Injection": (
        "nginx",
        "# Reject unexpected Host headers before they reach the app:\n"
        "server { listen 80 default_server; return 421; }\n"
        "server { listen 80; server_name app.example.com; ... }",
    ),
    "Subdomain Takeover": (
        "text",
        "# Remove the dangling DNS record pointing at an unclaimed service,\n"
        "# or re-claim the resource (S3 bucket / CNAME target) before an attacker does.",
    ),
    "JWT Security": (
        "python",
        "import jwt\n"
        "jwt.decode(token, KEY, algorithms=[\"RS256\"])  # pin the algorithm\n"
        "# Reject alg=none; use a 256-bit+ secret for HMAC; always verify exp/aud/iss.",
    ),
    "Known Vulnerabilities (CVE)": (
        "text",
        "# Upgrade the affected component to a fixed release and redeploy;\n"
        "# add it to your dependency-scanning / patch cadence.",
    ),
}

_DEFAULT = ("text", "Apply the recommendation above and re-scan to confirm the fix.")


def fix_for(category: str) -> tuple[str, str]:
    return _FIXES.get(category, _DEFAULT)


def enrich(findings: list[Finding], llm=None, enabled: bool = True, max_llm: int = 8) -> None:
    """Attach a code/config fix to each finding's ``meta['fix']`` in place."""
    if not enabled:
        return
    for f in findings:
        lang, snippet = fix_for(f.category)
        f.meta.setdefault("fix_lang", lang)
        f.meta.setdefault("fix", snippet)

    if not (llm and getattr(llm, "available", False)):
        return

    # Tailor the highest-impact findings with the model.
    top = sorted(findings, key=lambda f: f.confidence, reverse=True)[:max_llm]
    for f in top:
        system = (
            "You are an application security engineer. Given one finding, output a "
            "minimal, correct code or configuration snippet that fixes it. No prose."
        )
        prompt = (
            f"Finding: {f.issue}\nCategory: {f.category}\nLocation: {f.location}\n"
            f"Current advice: {f.recommendation}\n"
            'Return JSON: {"language": "<lang>", "snippet": "<code>"}'
        )
        data = llm.chat_json(prompt, system=system, max_tokens=400)
        snippet = (data or {}).get("snippet", "")
        if isinstance(snippet, str) and snippet.strip():
            f.meta["fix"] = snippet.strip()
            f.meta["fix_lang"] = (data or {}).get("language", f.meta.get("fix_lang", "text"))
            f.meta["fix_source"] = "llm"
