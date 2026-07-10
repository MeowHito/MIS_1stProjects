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
TOOL_VERSION = "0.2.0"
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

    # Crawler.
    crawl: bool = True
    max_pages: int = 40
    max_depth: int = 2
    same_host_only: bool = True

    # LLM / agent.
    llm_enabled: bool = True
    llm_model: str = os.getenv("AUDIT_LLM_MODEL", "gpt-4o-mini")
    agent_enabled: bool = True
    # Deterministic seeds cover the first 3 steps; extra steps are LLM-guided.
    agent_max_steps: int = 4
    # Cap params probed per target to bound request/LLM volume.
    agent_max_targets: int = 12
    validate_findings: bool = True

    # CVE correlation.
    cve_enabled: bool = True
    nvd_api_key: str = field(default_factory=lambda: os.getenv("NVD_API_KEY", ""))

    # Headless browser (optional, needs playwright + browsers installed).
    browser_enabled: bool = False

    # History / regression.
    history_enabled: bool = True
    history_db: str = "report/history.sqlite3"

    # Output.
    report_path: str = "report/security_audit_report.html"

    @property
    def openai_api_key(self) -> str:
        return os.getenv("OPENAI_API_KEY", "")
