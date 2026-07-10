"""Scan orchestrator: ties crawling, scanning, CVE, agent, history, report."""

from __future__ import annotations

from urllib.parse import urlparse

from .config import ScanConfig
from .http_client import HttpClient
from .llm import LLMClient
from .models import Finding, TargetResult, calculate_security_score, get_risk_level
from .crawler import Crawler
from .fingerprint import fingerprint
from .cve import CVEEngine
from .agent import PentestAgent
from .browser import BrowserEngine, is_available as browser_available
from .history import HistoryStore
from .insights import generate_summary
from . import report_html
from . import scanners


class Auditor:
    def __init__(self, config: ScanConfig | None = None) -> None:
        self.config = config or ScanConfig()
        self.client = HttpClient(
            self.config.user_agent, self.config.timeout, self.config.request_delay
        )
        self.llm = LLMClient(self.config.openai_api_key, self.config.llm_model)
        self.cve_engine = CVEEngine(self.config) if self.config.cve_enabled else None
        self.agent = (
            PentestAgent(self.client, self.llm, self.config)
            if self.config.agent_enabled
            else None
        )
        self.browser = BrowserEngine(self.config) if self.config.browser_enabled else None
        self.history = (
            HistoryStore(self.config.history_db) if self.config.history_enabled else None
        )

    def _log(self, msg: str) -> None:
        print(msg, flush=True)

    def scan_target(self, url: str) -> TargetResult:
        self._log(f"\n🔍 {url}")
        result = TargetResult(url=url)

        # 1. Passive + active configuration checks.
        passive_checks = [
            ("Security Headers", scanners.check_security_headers),
            ("SSL/TLS", scanners.check_ssl_tls),
            ("Cookies", scanners.check_cookie_security),
            ("Information Disclosure", scanners.check_information_disclosure),
            ("CORS", scanners.check_cors_policy),
        ]
        for name, fn in passive_checks:
            self._log(f"  ⚡ {name} ...")
            try:
                result.findings.extend(fn(self.client, url))
            except Exception as exc:
                self._log(f"     ! {name} error: {exc}")

        # 2. Crawl + attack-surface mapping.
        if self.config.crawl:
            self._log("  🕸️  Crawling / mapping attack surface ...")
            try:
                result.endpoints = Crawler(self.client, self.config).crawl(url)
                self._log(f"     found {len(result.endpoints)} endpoint(s)")
            except Exception as exc:
                self._log(f"     ! crawl error: {exc}")

        # 3. Fingerprint tech stack.
        try:
            r = self.client.get(url)
            result.technologies = fingerprint(r, r.text)
            if result.technologies:
                names = ", ".join(
                    t["name"] + (f"/{t['version']}" if t["version"] else "")
                    for t in result.technologies
                )
                self._log(f"  🧬 Tech: {names}")
        except Exception:
            pass

        # 4. CVE / EPSS correlation.
        if self.cve_engine and result.technologies:
            self._log("  📚 Correlating CVEs (NVD + EPSS) ...")
            try:
                cve_findings = self.cve_engine.correlate(url, result.technologies)
                result.findings.extend(cve_findings)
                self._log(f"     {len(cve_findings)} CVE match(es)")
            except Exception as exc:
                self._log(f"     ! CVE error: {exc}")

        # 5. Agentic adaptive pentest + PoC validation.
        if self.agent:
            mode = "LLM-guided" if self.llm.available else "deterministic"
            self._log(f"  🤖 Agentic pentest ({mode}) ...")
            try:
                agent_findings = self.agent.run(url, result.endpoints)
                # Drop validated false positives from the report body.
                kept = [f for f in agent_findings if f.validation != "false_positive"]
                result.findings.extend(kept)
                self._log(
                    f"     {len(kept)} finding(s) kept, "
                    f"{len(agent_findings) - len(kept)} false positive(s) filtered"
                )
            except Exception as exc:
                self._log(f"     ! agent error: {exc}")

        # 6. Headless-browser DOM-XSS (optional).
        if self.browser:
            ok, reason = browser_available()
            if ok:
                self._log("  🌐 Headless DOM-XSS scan ...")
                try:
                    result.findings.extend(self.browser.scan(url, result.endpoints))
                except Exception as exc:
                    self._log(f"     ! browser error: {exc}")
            else:
                self._log(f"  🌐 Headless browser skipped: {reason}")

        # 7. Regression vs previous scan.
        if self.history:
            try:
                result.regression = self.history.detect_regression(result)
            except Exception:
                pass

        return result

    def run(self, targets: list[str]) -> list[TargetResult]:
        results: list[TargetResult] = []
        for url in targets:
            results.append(self.scan_target(url))

        # Executive summary (bilingual).
        all_findings: list[Finding] = [f for r in results for f in r.findings]
        summary = generate_summary(self.llm, all_findings)

        # Persist history + collect time-series for the report.
        timeseries: dict[str, list] = {}
        if self.history:
            for r in results:
                self.history.save(r)
                timeseries[r.url] = self.history.timeseries(r.url)
            self.history.close()

        path = report_html.write_report(results, summary, timeseries, self.config)
        self._print_summary(results, all_findings, path)
        return results

    def _print_summary(self, results, all_findings, path) -> None:
        score = calculate_security_score(all_findings)
        risk, _ = get_risk_level(score)
        self._log("\n" + "=" * 56)
        self._log(f"  Security Score : {score}/100  ({risk})")
        self._log(f"  Total findings : {len(all_findings)}")
        self._log(f"  Targets        : {len(results)}")
        self._log(f"  Report         : {path}")
        if not self.llm.available:
            self._log(f"  Note           : LLM disabled ({self.llm.disabled_reason})")
        self._log("=" * 56)
