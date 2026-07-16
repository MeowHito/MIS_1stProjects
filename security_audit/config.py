"""Runtime configuration for the audit toolkit."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

load_dotenv()

# Report / branding metadata.
AUDITOR_NAME = os.getenv("AUDITOR_NAME", "Narongpol Chunu")
AUDITOR_ROLE = os.getenv("AUDITOR_ROLE", "หนึ่งในกรรมการบริษัท Action.in.th")
TOOL_NAME = "Agentic Security Audit"
TOOL_VERSION = "0.5.0"
COMPANY_NAME = os.getenv("COMPANY_NAME", "Action.in.th (https://action.in.th)")


@dataclass
class ScanConfig:
    """Tunables for a scan run. Sensible, safe-by-default values."""

    # HTTP behaviour.
    user_agent: str = (
        "Mozilla/5.0 (SecurityAudit; +authorized-testing) "
        "AppleWebKit/537.36 Chrome/124 Safari/537.36"
    )
    timeout: float = 10.0
    # Politeness: seconds to wait between requests to the same host.
    request_delay: float = 0.3
    # Rate limiting + safety budget.
    max_rps: float = 0.0            # 0 = only request_delay applies
    max_requests: int = 0          # 0 = unlimited requests per client
    # Scope guard: extra hostnames allowed beyond the target hosts (subdomains
    # of any in-scope host are always allowed). Empty = derive from targets.
    scope_hosts: list[str] = field(default_factory=list)
    scope_enabled: bool = True

    # Authenticated scanning.
    auth_cookies: dict = field(default_factory=dict)   # {name: value}
    auth_headers: dict = field(default_factory=dict)   # {Header: value}
    auth_bearer: str = ""                              # -> Authorization: Bearer
    login_url: str = ""                                # form-login endpoint
    login_data: dict = field(default_factory=dict)     # {field: value}
    login_success_text: str = ""                       # confirms login worked
    # Optional second identity for cross-account IDOR confirmation.
    idor_second_cookies: dict = field(default_factory=dict)
    idor_second_login_data: dict = field(default_factory=dict)

    # Out-of-band (OOB) collaborator for blind SSRF/XXE/RCE.
    oob_enabled: bool = False
    oob_host: str = ""             # public host/IP the target can reach back on
    oob_port: int = 8899
    oob_wait: float = 3.0          # seconds to wait for callbacks before resolving

    # Remediation-as-code (LLM enrichment on top of the static fix library).
    remediation_enabled: bool = True

    # Crawler.
    crawl: bool = True
    max_pages: int = 40
    max_depth: int = 2
    same_host_only: bool = True

    # LLM / agent.
    # Per-scan API key override. When set, it takes precedence over the
    # OPENAI_API_KEY environment variable. The web backend uses this to inject
    # a tester-supplied key for a single scan without mutating global env
    # (which would be unsafe across concurrent scans). Never persisted.
    api_key_override: str = ""
    llm_enabled: bool = True
    llm_model: str = os.getenv("AUDIT_LLM_MODEL", "gpt-4o-mini")
    agent_enabled: bool = True
    # Deterministic seeds cover the first 3 steps; extra steps are LLM-guided.
    agent_max_steps: int = 4
    # Cap params probed per target to bound request/LLM volume.
    agent_max_targets: int = 12
    # Time-based command-injection probes sleep, so cap them harder.
    cmdi_max_targets: int = 4
    # XXE POSTs an XML body per endpoint; cap the number of endpoints tried.
    xxe_max_targets: int = 5
    validate_findings: bool = True

    # CVE correlation.
    cve_enabled: bool = True
    nvd_api_key: str = field(default_factory=lambda: os.getenv("NVD_API_KEY", ""))

    # Headless browser (optional, needs playwright + browsers installed).
    browser_enabled: bool = False

    # Concurrency: scan this many targets in parallel (1 = sequential).
    max_workers: int = 1

    # History / regression.
    history_enabled: bool = True
    history_db: str = "report/history.sqlite3"

    # Output.
    report_path: str = "report/security_audit_report.html"
    # Optional machine-readable exports (empty = disabled).
    json_export: str = ""
    sarif_export: str = ""

    @property
    def openai_api_key(self) -> str:
        return self.api_key_override or os.getenv("OPENAI_API_KEY", "")
