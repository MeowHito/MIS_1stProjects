"""CVE / exploit correlation engine (feature 4).

For each fingerprinted technology with a version, queries the NVD 2.0 API for
matching CVEs, then enriches them with EPSS exploit-probability scores from
FIRST.org. Produces Findings with a computed exploitability priority.

Both APIs are public and rate-limited. Everything degrades gracefully: on any
network/parse error the engine simply returns fewer (or no) findings.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request

from .models import Finding

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CATEGORY = "Known Vulnerabilities (CVE)"


def _http_json(url: str, headers: dict | None = None, timeout: float = 20.0) -> dict:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _cvss_severity(metrics: dict) -> tuple[str, float]:
    """Extract (severity_label, base_score) preferring CVSS v3.x."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            data = arr[0].get("cvssData", {})
            score = float(data.get("baseScore", 0.0))
            sev = arr[0].get("baseSeverity") or data.get("baseSeverity") or ""
            return sev.title(), score
    return "", 0.0


def _map_severity(cvss_label: str, base_score: float) -> str:
    if cvss_label in ("Critical", "High", "Medium", "Low"):
        return cvss_label
    if base_score >= 9.0:
        return "Critical"
    if base_score >= 7.0:
        return "High"
    if base_score >= 4.0:
        return "Medium"
    return "Low"


def _parse_version(v: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in re.split(r"[.\-+_]", str(v)):
        m = re.match(r"\d+", chunk)
        if not m:
            break
        parts.append(int(m.group()))
    return tuple(parts)


def _vcmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _version_affected(ver: str, cpe_match: dict) -> bool:
    """Is ``ver`` within the affected range described by a CPE match node?"""
    v = _parse_version(ver)
    if not v:
        return False
    has_range = False
    for key, op in (
        ("versionStartIncluding", lambda c: c >= 0),
        ("versionStartExcluding", lambda c: c > 0),
        ("versionEndIncluding", lambda c: c <= 0),
        ("versionEndExcluding", lambda c: c < 0),
    ):
        bound = cpe_match.get(key)
        if bound:
            has_range = True
            if not op(_vcmp(v, _parse_version(bound))):
                return False
    if has_range:
        return True
    # No explicit range: fall back to the exact version in the CPE string.
    criteria = cpe_match.get("criteria", "")
    parts = criteria.split(":")
    cpe_ver = parts[5] if len(parts) > 5 else "*"
    if cpe_ver in ("*", "-", ""):
        return False  # "all versions" is too broad; skip to avoid false positives
    return _vcmp(v, _parse_version(cpe_ver)) == 0


def _matches_version(product: str, version: str, cve: dict) -> bool:
    product = product.lower()
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if not cpe_match.get("vulnerable", False):
                    continue
                criteria = cpe_match.get("criteria", "").lower()
                cpe_parts = criteria.split(":")
                cpe_product = cpe_parts[4] if len(cpe_parts) > 4 else ""
                if product not in (cpe_product, cpe_product.replace("_", "")):
                    if product not in cpe_product:
                        continue
                if _version_affected(version, cpe_match):
                    return True
    return False


class CVEEngine:
    def __init__(self, config) -> None:
        self.config = config
        self._epss_cache: dict[str, float] = {}

    # -- NVD ---------------------------------------------------------------
    def _query_nvd(self, keyword: str, limit: int = 40) -> list[dict]:
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": limit,
        }
        url = NVD_URL + "?" + urllib.parse.urlencode(params)
        headers = {"User-Agent": "SecurityAudit/0.2"}
        if self.config.nvd_api_key:
            headers["apiKey"] = self.config.nvd_api_key
        try:
            data = _http_json(url, headers=headers)
        except Exception:
            return []
        return data.get("vulnerabilities", [])

    # -- EPSS --------------------------------------------------------------
    def _epss_scores(self, cve_ids: list[str]) -> dict[str, float]:
        missing = [c for c in cve_ids if c not in self._epss_cache]
        if missing:
            url = EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(missing)})
            try:
                data = _http_json(url)
                for row in data.get("data", []):
                    self._epss_cache[row["cve"]] = float(row.get("epss", 0.0))
            except Exception:
                pass
            for c in missing:
                self._epss_cache.setdefault(c, 0.0)
        return {c: self._epss_cache.get(c, 0.0) for c in cve_ids}

    # -- Orchestration -----------------------------------------------------
    def correlate(self, url: str, technologies: list[dict]) -> list[Finding]:
        findings: list[Finding] = []
        for tech in technologies:
            version = (tech.get("version") or "").strip()
            name = tech.get("name", "")
            if not version:
                # Without a version, CVE matching is too noisy to be useful.
                continue
            # Search NVD by product name, then keep only CVEs whose CPE version
            # ranges actually cover the detected version.
            candidates = self._query_nvd(name)
            vulns = [
                v
                for v in candidates
                if _matches_version(name, version, v.get("cve", {}))
            ]
            if not vulns:
                continue

            cve_ids = [
                v.get("cve", {}).get("id", "") for v in vulns if v.get("cve", {}).get("id")
            ]
            epss = self._epss_scores(cve_ids)

            for v in vulns[:15]:
                cve = v.get("cve", {})
                cid = cve.get("id", "")
                if not cid:
                    continue
                descs = cve.get("descriptions", [])
                desc = next(
                    (d["value"] for d in descs if d.get("lang") == "en"),
                    descs[0]["value"] if descs else "",
                )
                sev_label, base_score = _cvss_severity(cve.get("metrics", {}))
                severity = _map_severity(sev_label, base_score)
                epss_score = epss.get(cid, 0.0)
                # Exploitability priority blends impact (CVSS) and likelihood (EPSS).
                priority = round((base_score / 10.0) * 0.5 + epss_score * 0.5, 3)

                refs = [
                    r.get("url", "")
                    for r in cve.get("references", [])[:4]
                    if r.get("url")
                ]
                findings.append(
                    Finding(
                        issue=f"{name} {version} — {cid} (CVSS {base_score or 'n/a'}, EPSS {epss_score:.2f})",
                        severity=severity,
                        category=CATEGORY,
                        impact=desc[:400],
                        recommendation=f"Update {name} beyond {version}; review vendor advisory for {cid}",
                        location=url,
                        confidence=0.6,
                        source="cve",
                        evidence=f"Version {version} within affected CPE range ({tech.get('source','')})",
                        meta={
                            "cve": cid,
                            "cvss": base_score,
                            "epss": epss_score,
                            "exploit_priority": priority,
                            "technology": name,
                            "version": version,
                            "references": refs,
                        },
                    )
                )
        # Most exploitable first.
        findings.sort(key=lambda f: f.meta.get("exploit_priority", 0), reverse=True)
        return findings
