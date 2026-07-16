"""Tests for the bilingual HTML report, focused on the per-category scorecard."""

from security_audit import report_html
from security_audit.config import ScanConfig
from security_audit.models import Finding, TargetResult


def _f(category, severity):
    return Finding(issue="x", severity=severity, category=category)


def test_topic_breakdown_covers_every_category():
    """Every finding category the tool emits must land in a topic (no leftovers)."""
    mapped = {c for _, _, _, cats in report_html.TOPIC_GROUPS for c in cats}
    # The canonical set of categories the scanners/agent produce.
    canonical = {
        "XSS Vulnerabilities", "SQL Injection", "Command Injection",
        "Server-Side Template Injection", "XML External Entity (XXE)",
        "Host Header Injection", "JWT Security", "Cookie Security",
        "Path Traversal", "Insecure Direct Object Reference (IDOR)",
        "Information Disclosure", "SSL/TLS Security", "Security Headers",
        "CORS Policy", "Discovery & Well-Known Files", "Open Redirect / SSRF",
        "Known Vulnerabilities (CVE)", "Subdomain Takeover",
    }
    assert canonical <= mapped


def test_topic_scores_mirror_global_formula():
    findings = [
        _f("SQL Injection", "Critical"),   # -20
        _f("Command Injection", "Critical"),  # -20
        _f("XSS Vulnerabilities", "High"),  # -10
        _f("Security Headers", "Medium"),   # -5
    ]
    rows = {r["key"]: r for r in report_html.topic_breakdown(findings)}
    assert rows["injection"]["score"] == 50   # 100 - 20 - 20 - 10
    assert rows["injection"]["total"] == 3
    assert rows["misconfig"]["score"] == 95   # 100 - 5
    # A topic with no findings is a clean pass.
    assert rows["takeover"]["score"] == 100
    assert rows["takeover"]["total"] == 0


def test_topic_score_floored_at_zero():
    rows = {r["key"]: r for r in report_html.topic_breakdown([_f("SQL Injection", "Critical")] * 10)}
    assert rows["injection"]["score"] == 0


def test_unmapped_category_falls_into_other():
    rows = {r["key"]: r for r in report_html.topic_breakdown([_f("Brand New Check", "High")])}
    assert "other" in rows
    assert rows["other"]["total"] == 1


def test_report_renders_scorecard_and_donut():
    findings = [_f("SQL Injection", "Critical"), _f("Security Headers", "Medium")]
    results = [TargetResult(url="https://ex.com", findings=findings)]
    html = report_html.HtmlReport(ScanConfig()).render(
        results, {"en": "ok", "th": "โอเค"}, {}
    )
    assert "topic-bars" in html          # per-category bar chart
    assert "donut" in html               # severity pie/donut
    assert "คะแนนแยกตามหัวข้อ" in html    # Thai section title present
    assert "Score by Category" in html   # English section title present


def test_report_handles_zero_findings():
    html = report_html.HtmlReport(ScanConfig()).render(
        [TargetResult(url="https://clean.example")], {"en": "clean", "th": "สะอาด"}, {}
    )
    # All eight topics show a "passed" pill and the donut shows the check state.
    assert html.count("passed-pill") - 1 == len(report_html.TOPIC_GROUPS)
    assert "donut-check" in html
