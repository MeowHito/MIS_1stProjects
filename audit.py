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
    p.add_argument("--no-crawl", action="store_true", help="Disable crawling")
    p.add_argument("--no-cve", action="store_true", help="Disable CVE correlation")
    p.add_argument("--no-agent", action="store_true", help="Disable the pentest agent")
    p.add_argument("--no-validate", action="store_true", help="Disable PoC validation")
    p.add_argument("--no-history", action="store_true", help="Disable history/regression")
    p.add_argument("--browser", action="store_true",
                   help="Enable headless DOM-XSS scan (requires playwright)")
    p.add_argument("--max-pages", type=int, default=None, help="Crawl page limit")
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
    if args.max_pages is not None:
        cfg.max_pages = args.max_pages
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
