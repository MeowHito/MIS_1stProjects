#!/usr/bin/env python3
"""Agentic web security audit — command-line entrypoint.

Reads targets (from --target or targets.txt) and produces a bilingual, themed
HTML report. Intended for AUTHORIZED testing of your own applications only.

Examples:
  python audit.py                          # scan targets.txt, full pipeline
  python audit.py -t https://example.com   # scan a single URL
  python audit.py --no-agent --no-cve      # faster, config-only checks
  python audit.py --browser                # add headless DOM-XSS (needs playwright)
"""

from __future__ import annotations

import argparse
import sys

from security_audit.config import ScanConfig, TOOL_NAME, TOOL_VERSION, AUDITOR_NAME
from security_audit.core import Auditor


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Agentic web security audit")
    p.add_argument("-t", "--target", action="append", default=[],
                   help="Target URL (repeatable). Overrides targets.txt.")
    p.add_argument("-f", "--targets-file", default="targets.txt",
                   help="File with one URL per line (default: targets.txt)")
    p.add_argument("-o", "--output", default=None, help="HTML report output path")
    p.add_argument("--json", dest="json_export", default=None,
                   help="Also write machine-readable JSON to this path")
    p.add_argument("--sarif", dest="sarif_export", default=None,
                   help="Also write SARIF 2.1.0 (for GitHub/GitLab code scanning)")
    p.add_argument("--workers", type=int, default=None,
                   help="Scan this many targets in parallel (default: 1)")
    p.add_argument("--no-crawl", action="store_true", help="Disable crawling")
    p.add_argument("--no-cve", action="store_true", help="Disable CVE correlation")
    p.add_argument("--no-agent", action="store_true", help="Disable the pentest agent")
    p.add_argument("--no-validate", action="store_true", help="Disable PoC validation")
    p.add_argument("--no-history", action="store_true", help="Disable history/regression")
    p.add_argument("--browser", action="store_true",
                   help="Enable headless DOM-XSS scan (requires playwright)")
    p.add_argument("--max-pages", type=int, default=None, help="Crawl page limit")

    auth = p.add_argument_group("authenticated scanning")
    auth.add_argument("--auth-cookie", action="append", default=[], metavar="name=value",
                      help="Session cookie to send (repeatable)")
    auth.add_argument("--auth-header", action="append", default=[], metavar="Name: value",
                      help="Header to send on every request (repeatable)")
    auth.add_argument("--auth-bearer", default=None, metavar="TOKEN",
                      help="Bearer token -> Authorization: Bearer <TOKEN>")
    auth.add_argument("--login-url", default=None, help="Form-login endpoint (POST)")
    auth.add_argument("--login-data", action="append", default=[], metavar="field=value",
                      help="Login form field (repeatable), e.g. --login-data user=admin")
    auth.add_argument("--login-success", default=None, metavar="TEXT",
                      help="Text that must appear on success to confirm login")

    safety = p.add_argument_group("safety / rate limiting")
    safety.add_argument("--max-rps", type=float, default=None,
                        help="Cap requests per second (per client)")
    safety.add_argument("--max-requests", type=int, default=None,
                        help="Abort a client after this many requests")
    safety.add_argument("--scope", action="append", default=[], metavar="HOST",
                        help="Extra in-scope host (repeatable); subdomains allowed")
    safety.add_argument("--no-scope", action="store_true",
                        help="Disable the scope guard (allow any host)")

    oob = p.add_argument_group("out-of-band (blind) checks")
    oob.add_argument("--oob", action="store_true",
                     help="Start an OOB collaborator to catch blind SSRF/XXE/RCE")
    oob.add_argument("--oob-host", default=None,
                     help="Public host/IP the target can reach back on")
    oob.add_argument("--oob-port", type=int, default=None, help="OOB listener port")
    return p.parse_args(argv)


def load_targets(args) -> list[str]:
    if args.target:
        return [t.strip() for t in args.target if t.strip()]
    try:
        with open(args.targets_file, "r", encoding="utf-8") as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except FileNotFoundError:
        print(f"❌ No targets: pass --target URL or create {args.targets_file}")
        return []


def build_config(args) -> ScanConfig:
    cfg = ScanConfig()
    cfg.crawl = not args.no_crawl
    cfg.cve_enabled = not args.no_cve
    cfg.agent_enabled = not args.no_agent
    cfg.validate_findings = not args.no_validate
    cfg.history_enabled = not args.no_history
    cfg.browser_enabled = args.browser
    if args.output:
        cfg.report_path = args.output
    if args.json_export:
        cfg.json_export = args.json_export
    if args.sarif_export:
        cfg.sarif_export = args.sarif_export
    if args.max_pages is not None:
        cfg.max_pages = args.max_pages
    if args.workers is not None:
        cfg.max_workers = args.workers

    # Authentication.
    from security_audit.auth import parse_kv
    cfg.auth_cookies = parse_kv(args.auth_cookie, sep="=")
    cfg.auth_headers = parse_kv(args.auth_header, sep=":")
    cfg.auth_bearer = args.auth_bearer or ""
    cfg.login_url = args.login_url or ""
    cfg.login_data = parse_kv(args.login_data, sep="=")
    cfg.login_success_text = args.login_success or ""

    # Safety / rate limiting.
    if args.max_rps is not None:
        cfg.max_rps = args.max_rps
    if args.max_requests is not None:
        cfg.max_requests = args.max_requests
    cfg.scope_hosts = list(args.scope)
    cfg.scope_enabled = not args.no_scope

    # Out-of-band.
    cfg.oob_enabled = args.oob
    if args.oob_host:
        cfg.oob_host = args.oob_host
    if args.oob_port is not None:
        cfg.oob_port = args.oob_port
    return cfg


def main(argv=None) -> int:
    args = parse_args(argv)
    targets = load_targets(args)
    if not targets:
        return 1

    print("=" * 56)
    print(f"  🛡️  {TOOL_NAME} {TOOL_VERSION}")
    print(f"      Authorized security testing · by {AUDITOR_NAME}")
    print("=" * 56)
    print(f"  Targets: {', '.join(targets)}")

    auditor = Auditor(build_config(args))
    auditor.run(targets)
    return 0


if __name__ == "__main__":
    sys.exit(main())
