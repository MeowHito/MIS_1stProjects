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
from . import taxonomy
from . import export
from . import remediation
from .auth import Authenticator
from .oob import OOBCollaborator


class _Components:
    """Per-scan HTTP client + engines. Fresh instances make a target scan
    self-contained, which is what lets targets run on separate threads safely."""

    def __init__(self, client, cve_engine, agent, browser) -> None:
        self.client = client
        self.cve_engine = cve_engine
        self.agent = agent
        self.browser = browser


class Auditor:
    def __init__(self, config: ScanConfig | None = None) -> None:
        self.config = config or ScanConfig()
        self.llm = LLMClient(self.config.openai_api_key, self.config.llm_model)
        self.history = (
            HistoryStore(self.config.history_db) if self.config.history_enabled else None
        )
        self.authenticator = Authenticator(self.config)
        self.oob: OOBCollaborator | None = None
        # Populated in run(): the authorized host scope and captured session.
        self._scope_hosts: set[str] | None = None
        self._auth_state = None
        self._components = self._new_components()
        # Backward-compatible attribute access for callers/tests.
        self.client = self._components.client
        self.cve_engine = self._components.cve_engine
        self.agent = self._components.agent
        self.browser = self._components.browser

    def _new_components(self) -> "_Components":
        client = HttpClient(
            self.config.user_agent,
            self.config.timeout,
            self.config.request_delay,
            max_rps=self.config.max_rps,
            max_requests=self.config.max_requests,
            scope_hosts=self._scope_hosts,
        )
        if self._auth_state is not None:
            self._auth_state.apply_to(client)
        cve_engine = CVEEngine(self.config) if self.config.cve_enabled else None
        agent = (
            PentestAgent(client, self.llm, self.config, oob=self.oob)
            if self.config.agent_enabled
            else None
        )
        browser = BrowserEngine(self.config) if self.config.browser_enabled else None
        return _Components(client, cve_engine, agent, browser)

    def _prepare_session(self, targets: list[str]) -> None:
        """Compute scope, authenticate, and start the OOB collaborator (once)."""
        if self.config.scope_enabled:
            hosts = {urlparse(t).hostname for t in targets if urlparse(t).hostname}
            hosts.update(self.config.scope_hosts or [])
            self._scope_hosts = {h for h in hosts if h}

        if self.oob is None and self.config.oob_enabled:
            collab = OOBCollaborator(self.config.oob_host, self.config.oob_port)
            if collab.start():
                self.oob = collab
                self._log(f"  🛰️  OOB collaborator listening on {collab.host}:{collab.port}")
            else:
                self._log("  ! OOB collaborator failed to bind; blind checks disabled")

        # Rebuild the default components with scope/oob applied, then log in.
        self._components = self._new_components()
        if self.authenticator.enabled():
            self._auth_state = self.authenticator.establish(self._components.client)
            self._log(f"  🔐 Auth: {self._auth_state.detail}")
            self._components = self._new_components()

        self.client = self._components.client
        self.cve_engine = self._components.cve_engine
        self.agent = self._components.agent
        self.browser = self._components.browser

    def _log(self, msg: str) -> None:
        print(msg, flush=True)

    def scan_target(self, url: str, comp: "_Components | None" = None) -> TargetResult:
        comp = comp or self._components
        client = comp.client
        self._log(f"\n🔍 {url}")
        result = TargetResult(url=url)

        # 1. Passive + active configuration checks.
        passive_checks = [
            ("Security Headers", scanners.check_security_headers),
            ("SSL/TLS", scanners.check_ssl_tls),
            ("Cookies", scanners.check_cookie_security),
            ("Information Disclosure", scanners.check_information_disclosure),
            ("CORS", scanners.check_cors_policy),
            ("Well-Known Files", scanners.check_well_known),
            ("Host Header", scanners.check_host_header),
            ("Subdomain Takeover", scanners.check_subdomain_takeover),
            ("JWT", scanners.check_jwt),
        ]
        for name, fn in passive_checks:
            self._log(f"  ⚡ {name} ...")
            try:
                result.findings.extend(fn(client, url))
            except Exception as exc:
                self._log(f"     ! {name} error: {exc}")

        # 2. Crawl + attack-surface mapping.
        if self.config.crawl:
            self._log("  🕸️  Crawling / mapping attack surface ...")
            try:
                result.endpoints = Crawler(client, self.config).crawl(url)
                self._log(f"     found {len(result.endpoints)} endpoint(s)")
            except Exception as exc:
                self._log(f"     ! crawl error: {exc}")

        # 3. Fingerprint tech stack.
        try:
            r = client.get(url)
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
        if comp.cve_engine and result.technologies:
            self._log("  📚 Correlating CVEs (NVD + EPSS) ...")
            try:
                cve_findings = comp.cve_engine.correlate(url, result.technologies)
                result.findings.extend(cve_findings)
                self._log(f"     {len(cve_findings)} CVE match(es)")
            except Exception as exc:
                self._log(f"     ! CVE error: {exc}")

        # 5. Agentic adaptive pentest + PoC validation.
        if comp.agent:
            mode = "LLM-guided" if self.llm.available else "deterministic"
            self._log(f"  🤖 Agentic pentest ({mode}) ...")
            try:
                agent_findings = comp.agent.run(url, result.endpoints)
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
        if comp.browser:
            ok, reason = browser_available()
            if ok:
                self._log("  🌐 Headless DOM-XSS scan ...")
                try:
                    result.findings.extend(comp.browser.scan(url, result.endpoints))
                except Exception as exc:
                    self._log(f"     ! browser error: {exc}")
            else:
                self._log(f"  🌐 Headless browser skipped: {reason}")

        # 7. Tag every finding with CWE / OWASP Top 10 identifiers.
        for f in result.findings:
            taxonomy.annotate(f)

        return result

    def run(self, targets: list[str]) -> list[TargetResult]:
        self._prepare_session(targets)
        try:
            results = self._scan_all(targets)
        finally:
            if self.oob is not None:
                self.oob.stop()

        # Regression vs previous scan (kept on the main thread: SQLite access).
        if self.history:
            for r in results:
                try:
                    r.regression = self.history.detect_regression(r)
                except Exception:
                    pass

        # Executive summary (bilingual).
        all_findings: list[Finding] = [f for r in results for f in r.findings]
        summary = generate_summary(self.llm, all_findings)

        # Attach concrete, copy-pasteable fixes to each finding.
        remediation.enrich(
            all_findings, llm=self.llm, enabled=self.config.remediation_enabled
        )

        # Persist history + collect time-series for the report.
        timeseries: dict[str, list] = {}
        if self.history:
            for r in results:
                self.history.save(r)
                timeseries[r.url] = self.history.timeseries(r.url)
            self.history.close()

        path = report_html.write_report(results, summary, timeseries, self.config)

        # Optional machine-readable exports for CI / code-scanning.
        extra_outputs: list[str] = []
        if self.config.json_export:
            try:
                extra_outputs.append(export.write_json(results, summary, self.config.json_export))
            except Exception as exc:
                self._log(f"  ! JSON export error: {exc}")
        if self.config.sarif_export:
            try:
                extra_outputs.append(export.write_sarif(results, self.config.sarif_export))
            except Exception as exc:
                self._log(f"  ! SARIF export error: {exc}")

        self._print_summary(results, all_findings, path, extra_outputs)
        return results

    def _scan_all(self, targets: list[str]) -> list[TargetResult]:
        workers = max(1, getattr(self.config, "max_workers", 1))
        # The headless browser (Playwright sync API) is not thread-safe, so a
        # browser-enabled run always falls back to sequential scanning.
        if workers == 1 or len(targets) < 2 or self.config.browser_enabled:
            return [self.scan_target(url) for url in targets]

        from concurrent.futures import ThreadPoolExecutor

        self._log(f"\n⚙️  Scanning {len(targets)} targets with {workers} workers ...")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            # Each target gets its own client/engines so threads never share state.
            return list(
                pool.map(lambda u: self.scan_target(u, self._new_components()), targets)
            )

    def _print_summary(self, results, all_findings, path, extra_outputs=None) -> None:
        score = calculate_security_score(all_findings)
        risk, _ = get_risk_level(score)
        self._log("\n" + "=" * 56)
        self._log(f"  Security Score : {score}/100  ({risk})")
        self._log(f"  Total findings : {len(all_findings)}")
        self._log(f"  Targets        : {len(results)}")
        self._log(f"  Report         : {path}")
        for out in extra_outputs or []:
            self._log(f"  Export         : {out}")
        if not self.llm.available:
            self._log(f"  Note           : LLM disabled ({self.llm.disabled_reason})")
        self._log("=" * 56)
