"""Machine-readable exports: JSON and SARIF 2.1.0.

The HTML report is for humans; these exports are for pipelines. SARIF drops
straight into GitHub Code Scanning / GitLab so findings show up as annotations
on a pull request, which is what makes the "wire it into CI/CD" story real.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from .config import TOOL_NAME, TOOL_VERSION
from .models import (
    Finding,
    TargetResult,
    calculate_security_score,
    get_risk_level,
    severity_counts,
)

# SARIF result levels: only error / warning / note / none are valid.
_SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}

# GitHub renders these as the security-severity ranking (0.0-10.0).
_SECURITY_SEVERITY = {
    "Critical": "9.5",
    "High": "8.0",
    "Medium": "5.5",
    "Low": "3.0",
    "Info": "1.0",
}


def build_json(results: list[TargetResult], summary: dict) -> dict:
    """A single self-describing document of the whole run."""
    all_findings: list[Finding] = [f for r in results for f in r.findings]
    score = calculate_security_score(all_findings)
    risk_label, _ = get_risk_level(score)
    return {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "security_score": score,
            "risk_level": risk_label,
            "total_findings": len(all_findings),
            "severity_counts": severity_counts(all_findings),
            "narrative": summary,
        },
        "targets": [r.as_dict() for r in results],
    }


def write_json(results: list[TargetResult], summary: dict, path: str) -> str:
    doc = build_json(results, summary)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    return path


def _rule_id(category: str) -> str:
    return "".join(ch if ch.isalnum() else "-" for ch in category).strip("-").lower()


def build_sarif(results: list[TargetResult]) -> dict:
    all_findings: list[Finding] = [f for r in results for f in r.findings]

    # One rule per finding category, deduplicated.
    rules: dict[str, dict] = {}
    sarif_results: list[dict] = []
    for f in all_findings:
        rid = _rule_id(f.category)
        if rid not in rules:
            props: dict = {}
            if f.meta.get("cwe"):
                props["tags"] = ["security", f.meta["cwe"]]
                if f.meta.get("owasp"):
                    props["tags"].append(f.meta["owasp"])
            rules[rid] = {
                "id": rid,
                "name": f.category.replace(" ", ""),
                "shortDescription": {"text": f.category},
                "properties": props,
            }

        result_props = {"confidence": f.confidence, "validation": f.validation}
        if f.meta.get("cwe"):
            result_props["cwe"] = f.meta["cwe"]
        if f.meta.get("owasp"):
            result_props["owasp"] = f.meta["owasp"]
        if f.meta.get("fix"):
            result_props["suggested_fix"] = f.meta["fix"]
        rule_props = rules[rid]["properties"]
        rule_props["security-severity"] = _SECURITY_SEVERITY.get(f.severity, "1.0")

        message = f.issue
        if f.recommendation:
            message += f"\nRecommendation: {f.recommendation}"

        sarif_results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location or "unknown"}
                        }
                    }
                ],
                "properties": result_props,
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/MeowHito/AI-SecurityAudit",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def write_sarif(results: list[TargetResult], path: str) -> str:
    doc = build_sarif(results)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    return path
