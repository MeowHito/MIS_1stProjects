"""Bilingual, themed, self-contained HTML report (feature 7).

Renders one standalone .html file (no external assets) with:
  * light / dark theme toggle,
  * language toggle: English, Thai, or both (default),
  * large, readable typography,
  * score gauge, severity bars, tech stack, CVE table, attack-surface list,
    posture trend sparkline, and grouped findings with severity + confidence.

Everything is inlined so the file opens anywhere and is easy to share.
"""

from __future__ import annotations

import html
import json
from datetime import datetime

from . import config as cfg
from .models import (
    Finding,
    TargetResult,
    SEVERITY_ORDER,
    SEVERITY_WEIGHTS,
    calculate_security_score,
    get_risk_level,
    severity_counts,
)

SEVERITY_COLORS = {
    "Critical": "#ef4444",
    "High": "#f97316",
    "Medium": "#f59e0b",
    "Low": "#3b82f6",
    "Info": "#94a3b8",
}

# Thai labels for severities, so the by-category breakdown reads in both languages.
SEVERITY_TH = {
    "Critical": "วิกฤต",
    "High": "สูง",
    "Medium": "ปานกลาง",
    "Low": "ต่ำ",
    "Info": "ข้อมูล",
}

# Human-friendly scan "topics" grouping every finding category the tool can
# produce (see taxonomy._MAP). Each topic is rendered with its own score so the
# report answers "how did we do on auth / injection / TLS / ..." at a glance.
# (key, english, thai, [finding categories])
TOPIC_GROUPS: list[tuple[str, str, str, list[str]]] = [
    (
        "injection", "Injection", "การฉีดโค้ด (Injection)",
        [
            "XSS Vulnerabilities", "SQL Injection", "Command Injection",
            "Server-Side Template Injection", "XML External Entity (XXE)",
            "Host Header Injection",
        ],
    ),
    (
        "auth", "Authentication & Session", "การยืนยันตัวตนและเซสชัน",
        ["JWT Security", "Cookie Security"],
    ),
    (
        "access", "Access Control", "การควบคุมการเข้าถึง",
        [
            "Path Traversal", "Insecure Direct Object Reference (IDOR)",
            "Information Disclosure",
        ],
    ),
    (
        "crypto", "Cryptography / TLS", "การเข้ารหัสและ TLS",
        ["SSL/TLS Security"],
    ),
    (
        "misconfig", "Security Misconfiguration", "การตั้งค่าที่ไม่ปลอดภัย",
        ["Security Headers", "CORS Policy", "Discovery & Well-Known Files"],
    ),
    (
        "ssrf", "SSRF & Open Redirect", "SSRF และการเปลี่ยนเส้นทาง",
        ["Open Redirect / SSRF"],
    ),
    (
        "components", "Vulnerable Components", "คอมโพเนนต์ที่มีช่องโหว่",
        ["Known Vulnerabilities (CVE)"],
    ),
    (
        "takeover", "Subdomain Takeover", "การยึดครองโดเมนย่อย",
        ["Subdomain Takeover"],
    ),
]


def topic_breakdown(findings: list[Finding]) -> list[dict]:
    """Per-topic score + severity counts across all findings.

    Score mirrors the global formula (100 minus severity weights, floored at 0),
    so a topic with no findings scores a clean 100 ("passed"). Any category not
    mapped above is collected into a trailing "Other" topic so nothing is lost.
    """
    by_cat: dict[str, list[Finding]] = {}
    for f in findings:
        by_cat.setdefault(f.category, []).append(f)

    mapped: set[str] = set()
    rows: list[dict] = []
    groups = list(TOPIC_GROUPS)
    for key, en, th, cats in groups:
        mapped.update(cats)
        items = [f for c in cats for f in by_cat.get(c, [])]
        rows.append(_topic_row(key, en, th, items))

    leftover = [f for f in findings if f.category not in mapped]
    if leftover:
        rows.append(_topic_row("other", "Other", "อื่น ๆ", leftover))
    return rows


def _topic_row(key: str, en: str, th: str, items: list[Finding]) -> dict:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in items:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    deduction = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in items)
    score = max(0, 100 - deduction)
    label, color = get_risk_level(score)
    return {
        "key": key, "en": en, "th": th, "score": score, "color": color,
        "risk": label, "total": len(items), "counts": counts,
    }

# UI strings in both languages: (english, thai).
L = {
    "title": ("Web Application Security Audit", "รายงานตรวจสอบความปลอดภัยเว็บแอปพลิเคชัน"),
    "subtitle": ("Automated + AI-assisted assessment", "การประเมินอัตโนมัติร่วมกับ AI"),
    "generated": ("Generated", "สร้างเมื่อ"),
    "auditor": ("Auditor", "ผู้ตรวจสอบ"),
    "tool": ("Tool", "เครื่องมือ"),
    "exec_summary": ("Executive Summary", "บทสรุปผู้บริหาร"),
    "score": ("Security Score", "คะแนนความปลอดภัย"),
    "risk": ("Risk Level", "ระดับความเสี่ยง"),
    "total": ("Total Findings", "จำนวนที่พบทั้งหมด"),
    "severity_breakdown": ("Severity Breakdown", "สัดส่วนตามระดับความรุนแรง"),
    "cat_score": ("Score by Category", "คะแนนแยกตามหัวข้อ"),
    "cat_intro": (
        "Each area the scanner checks gets its own score out of 100 — higher is safer. "
        "A perfect 100 means no issues were found in that area.",
        "แต่ละหัวข้อที่ระบบตรวจสอบจะมีคะแนนเต็ม 100 คะแนน ยิ่งสูงยิ่งปลอดภัย "
        "หากได้ 100 เต็มหมายความว่าไม่พบปัญหาในหัวข้อนั้น",
    ),
    "severity_share": ("Severity Share", "สัดส่วนความรุนแรง"),
    "passed": ("Passed — no issues", "ผ่าน — ไม่พบปัญหา"),
    "issues_found": ("issues", "รายการ"),
    "targets": ("Targets", "เป้าหมาย"),
    "tech_stack": ("Detected Technologies", "เทคโนโลยีที่ตรวจพบ"),
    "cve": ("Known CVEs (NVD + EPSS)", "ช่องโหว่ที่รู้จัก (NVD + EPSS)"),
    "attack_surface": ("Attack Surface", "พื้นผิวการโจมตี"),
    "trend": ("Security Posture Trend", "แนวโน้มความปลอดภัย"),
    "findings": ("Detailed Findings", "รายละเอียดสิ่งที่ตรวจพบ"),
    "impact": ("Impact", "ผลกระทบ"),
    "recommendation": ("Recommendation", "คำแนะนำ"),
    "evidence": ("Evidence", "หลักฐาน"),
    "location": ("Location", "ตำแหน่ง"),
    "confidence": ("Confidence", "ความเชื่อมั่น"),
    "validation": ("Validation", "การยืนยัน"),
    "no_findings": ("No issues found in scope.", "ไม่พบปัญหาในขอบเขตที่ตรวจสอบ"),
    "endpoints": ("Endpoints discovered", "เอ็นด์พอยต์ที่พบ"),
    "params": ("Parameters", "พารามิเตอร์"),
    "forms": ("Forms", "ฟอร์ม"),
    "theme": ("Theme", "ธีม"),
    "language": ("Language", "ภาษา"),
    "both": ("Both", "สองภาษา"),
    "methodology": ("Methodology", "วิธีการตรวจสอบ"),
    "disclaimer": ("Legal Disclaimer", "ข้อจำกัดความรับผิดชอบ"),
    "regression": ("Change vs Previous Scan", "การเปลี่ยนแปลงจากการสแกนครั้งก่อน"),
    "new_findings": ("New findings", "รายการใหม่"),
    "resolved": ("Resolved", "แก้ไขแล้ว"),
    "cvss": ("CVSS", "CVSS"),
    "epss": ("EPSS", "EPSS"),
    "priority": ("Exploit priority", "ลำดับความเสี่ยงถูกโจมตี"),
    "confirmed": ("Confirmed", "ยืนยันแล้ว"),
    "false_positive": ("Likely false positive", "อาจเป็นผลบวกลวง"),
    "unverified": ("Unverified", "ยังไม่ยืนยัน"),
    "cwe": ("CWE", "CWE"),
    "owasp": ("OWASP Top 10", "OWASP Top 10"),
    "fix": ("Suggested fix", "แนวทางแก้ไข (โค้ด)"),
    "validated_note": (
        "Findings marked Confirmed were re-tested with a proof-of-concept to reduce false positives.",
        "รายการที่ระบุว่า ‘ยืนยันแล้ว’ ผ่านการทดสอบซ้ำด้วย PoC เพื่อลดผลบวกลวง",
    ),
}


def _t(key: str) -> str:
    en, th = L[key]
    return (
        f'<span class="i18n" data-en="{html.escape(en)}" data-th="{html.escape(th)}">'
        f'<span class="en">{html.escape(en)}</span>'
        f'<span class="th">{html.escape(th)}</span></span>'
    )


def _bi(en: str, th: str) -> str:
    """Inline bilingual block for content (paragraphs)."""
    return (
        f'<div class="bi">'
        f'<p class="en">{html.escape(en)}</p>'
        f'<p class="th">{html.escape(th)}</p></div>'
    )


def _esc(s) -> str:
    return html.escape(str(s))


class HtmlReport:
    def __init__(self, config) -> None:
        self.config = config

    def render(
        self,
        results: list[TargetResult],
        summary: dict[str, str],
        timeseries: dict[str, list],
    ) -> str:
        all_findings: list[Finding] = [f for r in results for f in r.findings]
        score = calculate_security_score(all_findings)
        risk_label, risk_color = get_risk_level(score)
        counts = severity_counts(all_findings)

        parts = [
            self._head(),
            self._topbar(),
            '<main class="wrap">',
            self._header(),
            self._exec(summary, score, risk_label, risk_color, counts, len(all_findings)),
            self._category_scores(all_findings, counts),
            self._severity_bars(counts, len(all_findings)),
        ]
        for r in results:
            parts.append(self._target_section(r, timeseries.get(r.url, [])))
        parts.append(self._methodology())
        parts.append(self._disclaimer())
        parts.append("</main>")
        parts.append(self._script())
        parts.append("</body></html>")
        return "\n".join(parts)

    # -- sections ----------------------------------------------------------
    def _head(self) -> str:
        return (
            '<!doctype html><html lang="en" data-theme="light" data-lang="both">'
            "<head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>{_esc(L['title'][0])}</title>"
            f"<style>{_CSS}</style></head><body>"
        )

    def _topbar(self) -> str:
        return f"""
<header class="topbar">
  <div class="brand">🛡️ <span class="brandname">{_esc(cfg.TOOL_NAME)}</span></div>
  <div class="controls">
    <div class="ctrl">
      <span class="ctrl-label">{_t('language')}</span>
      <div class="seg" id="langseg">
        <button data-lang="en">EN</button>
        <button data-lang="th">ไทย</button>
        <button data-lang="both" class="active">EN+ไทย</button>
      </div>
    </div>
    <div class="ctrl">
      <span class="ctrl-label">{_t('theme')}</span>
      <button class="themebtn" id="themebtn" aria-label="toggle theme">🌙</button>
    </div>
  </div>
</header>"""

    def _header(self) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        return f"""
<section class="hero">
  <h1>{_t('title')}</h1>
  <p class="lead">{_t('subtitle')}</p>
  <div class="meta">
    <div><span class="k">{_t('generated')}</span><span class="v">{now}</span></div>
    <div><span class="k">{_t('auditor')}</span><span class="v">{_esc(cfg.AUDITOR_NAME)} · {_esc(cfg.AUDITOR_ROLE)}</span></div>
    <div><span class="k">{_t('tool')}</span><span class="v">{_esc(cfg.TOOL_NAME)} {_esc(cfg.TOOL_VERSION)}</span></div>
  </div>
</section>"""

    def _gauge(self, score: int, color: str) -> str:
        pct = max(0, min(100, score))
        return f"""
<div class="gauge" style="--pct:{pct};--gcol:{color}">
  <div class="gauge-inner"><span class="gauge-num">{score}</span><span class="gauge-den">/100</span></div>
</div>"""

    def _exec(self, summary, score, risk_label, risk_color, counts, total) -> str:
        cards = f"""
<div class="statgrid">
  <div class="stat">{self._gauge(score, risk_color)}<div class="stat-label">{_t('score')}</div></div>
  <div class="stat"><div class="bigpill" style="background:{risk_color}">{_esc(risk_label)}</div><div class="stat-label">{_t('risk')}</div></div>
  <div class="stat"><div class="bignum">{total}</div><div class="stat-label">{_t('total')}</div></div>
</div>"""
        return f"""
<section class="card">
  <h2>{_t('exec_summary')}</h2>
  {cards}
  {_bi(summary.get('en',''), summary.get('th',''))}
  <p class="note">{_t('validated_note')}</p>
</section>"""

    def _severity_bars(self, counts, total) -> str:
        rows = []
        maxc = max(counts.values()) or 1
        for sev in ["Critical", "High", "Medium", "Low", "Info"]:
            c = counts.get(sev, 0)
            w = int((c / maxc) * 100)
            rows.append(f"""
<div class="bar-row">
  <span class="bar-label">{_esc(sev)}</span>
  <div class="bar-track"><div class="bar-fill" style="width:{w}%;background:{SEVERITY_COLORS[sev]}"></div></div>
  <span class="bar-count">{c}</span>
</div>""")
        return f"""
<section class="card">
  <h2>{_t('severity_breakdown')}</h2>
  <div class="bars">{''.join(rows)}</div>
</section>"""

    def _sev_label(self, sev: str) -> str:
        return (
            f'<span class="i18n" data-en="{_esc(sev)}" data-th="{_esc(SEVERITY_TH.get(sev, sev))}">'
            f'<span class="en">{_esc(sev)}</span>'
            f'<span class="th">{_esc(SEVERITY_TH.get(sev, sev))}</span></span>'
        )

    def _category_scores(self, all_findings, counts) -> str:
        rows = topic_breakdown(all_findings)
        en, th = L["cat_intro"]
        return f"""
<section class="card">
  <h2>{_t('cat_score')}</h2>
  {_bi(en, th)}
  <div class="topic-charts">
    {self._topic_bars(rows)}
    {self._severity_donut(counts)}
  </div>
</section>"""

    def _topic_bars(self, rows: list[dict]) -> str:
        out = ['<div class="topic-bars">']
        for row in rows:
            name = (
                f'<span class="i18n"><span class="en">{_esc(row["en"])}</span>'
                f'<span class="th">{_esc(row["th"])}</span></span>'
            )
            # Compact severity breakdown, or a green "passed" pill when clean.
            if row["total"] == 0:
                sub = f'<span class="passed-pill">✓ {_t("passed")}</span>'
                tip = f'{row["en"]}: {row["score"]}/100 — no issues'
            else:
                chips = []
                tip_bits = []
                for sev in ["Critical", "High", "Medium", "Low", "Info"]:
                    c = row["counts"].get(sev, 0)
                    if not c:
                        continue
                    chips.append(
                        f'<span class="sevdot" style="--c:{SEVERITY_COLORS[sev]}">'
                        f'<i></i>{c} {self._sev_label(sev)}</span>'
                    )
                    tip_bits.append(f"{c} {sev}")
                sub = "".join(chips)
                tip = f'{row["en"]}: {row["score"]}/100 — {row["total"]} issue(s): ' + ", ".join(tip_bits)
            out.append(f"""
<div class="topic-row" title="{_esc(tip)}">
  <div class="topic-head">
    <span class="topic-name">{name}</span>
    <span class="topic-score" style="color:{row['color']}">{row['score']}<span class="topic-den">/100</span></span>
  </div>
  <div class="topic-track"><div class="topic-fill" style="width:{row['score']}%;background:{row['color']}"></div></div>
  <div class="topic-sub">{sub}</div>
</div>""")
        out.append("</div>")
        return "".join(out)

    def _severity_donut(self, counts: dict) -> str:
        order = ["Critical", "High", "Medium", "Low", "Info"]
        total = sum(counts.get(s, 0) for s in order)
        r, cx, cy = 60.0, 80.0, 80.0
        import math

        circ = 2 * math.pi * r
        segments = []
        legend = []
        accum = 0.0
        for sev in order:
            c = counts.get(sev, 0)
            if total and c:
                frac = c / total
                seg = frac * circ
                segments.append(
                    f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
                    f'stroke="{SEVERITY_COLORS[sev]}" stroke-width="22" '
                    f'stroke-dasharray="{seg:.2f} {circ - seg:.2f}" '
                    f'stroke-dashoffset="{-accum:.2f}">'
                    f'<title>{_esc(sev)}: {c} ({frac*100:.0f}%)</title></circle>'
                )
                accum += seg
            pct = (c / total * 100) if total else 0
            legend.append(f"""
<div class="dlg-row">
  <span class="dlg-dot" style="background:{SEVERITY_COLORS[sev]}"></span>
  <span class="dlg-name">{self._sev_label(sev)}</span>
  <span class="dlg-val">{c} · {pct:.0f}%</span>
</div>""")
        if not total:
            # Clean pass: a full soft ring plus a checkmark center.
            segments.append(
                f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
                f'stroke="#22c55e" stroke-width="22" opacity="0.85"></circle>'
            )
        center = (
            f'<text x="{cx}" y="{cy-4}" class="donut-num">{total}</text>'
            f'<text x="{cx}" y="{cy+16}" class="donut-cap">{_esc(L["issues_found"][0])}</text>'
            if total else
            f'<text x="{cx}" y="{cy+7}" class="donut-check">✓</text>'
        )
        return f"""
<div class="donut-wrap">
  <h3 class="donut-title">{_t('severity_share')}</h3>
  <div class="donut-flex">
    <svg class="donut" viewBox="0 0 160 160" role="img" aria-label="severity distribution">
      <g transform="rotate(-90 {cx} {cy})">{''.join(segments)}</g>
      {center}
    </svg>
    <div class="donut-legend">{''.join(legend)}</div>
  </div>
</div>"""

    def _target_section(self, r: TargetResult, series: list) -> str:
        score = calculate_security_score(r.findings)
        risk_label, risk_color = get_risk_level(score)
        blocks = [f"""
<section class="card target">
  <h2>{_t('targets')}: <a href="{_esc(r.url)}" class="turl">{_esc(r.url)}</a></h2>
  <div class="target-stats">
    <span class="chip" style="border-color:{risk_color}">{_t('score')}: <b>{score}/100</b></span>
    <span class="chip">{_t('risk')}: <b>{_esc(risk_label)}</b></span>
    <span class="chip">{_t('total')}: <b>{len(r.findings)}</b></span>
  </div>"""]
        blocks.append(self._regression(r))
        blocks.append(self._trend(series))
        blocks.append(self._tech(r))
        blocks.append(self._cve(r))
        blocks.append(self._attack_surface(r))
        blocks.append(self._findings(r))
        blocks.append("</section>")
        return "".join(blocks)

    def _regression(self, r: TargetResult) -> str:
        reg = r.regression or {}
        if not reg:
            return ""
        delta = reg.get("score_delta", 0)
        cls = "reg-up" if delta > 0 else ("reg-down" if delta < 0 else "reg-flat")
        arrow = "▲" if delta > 0 else ("▼" if delta < 0 else "▬")
        badge = "" if reg.get("baseline") else f'<span class="reg-badge {cls}">{arrow} {delta:+d}</span>'
        return f"""
<div class="subcard">
  <h3>{_t('regression')} {badge}</h3>
  <div class="reg-line">
    <span class="chip">{_t('new_findings')}: <b>{reg.get('new_findings',0)}</b></span>
    <span class="chip">{_t('resolved')}: <b>{reg.get('resolved_findings',0)}</b></span>
  </div>
  <p class="muted">{_esc(reg.get('message',''))}</p>
</div>"""

    def _trend(self, series: list) -> str:
        if not series or len(series) < 2:
            return ""
        scores = [row["score"] for row in series]
        n = len(scores)
        w, h = 520, 90
        step = w / (n - 1)
        pts = []
        for i, s in enumerate(scores):
            x = i * step
            y = h - (s / 100.0) * h
            pts.append(f"{x:.1f},{y:.1f}")
        poly = " ".join(pts)
        dots = "".join(
            f'<circle cx="{i*step:.1f}" cy="{h-(s/100.0)*h:.1f}" r="3" fill="var(--accent)"/>'
            for i, s in enumerate(scores)
        )
        return f"""
<div class="subcard">
  <h3>{_t('trend')}</h3>
  <svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none" role="img">
    <polyline fill="none" stroke="var(--accent)" stroke-width="2.5" points="{poly}"/>
    {dots}
  </svg>
  <p class="muted">{len(scores)} scans · latest {scores[-1]}/100</p>
</div>"""

    def _tech(self, r: TargetResult) -> str:
        if not r.technologies:
            return ""
        chips = "".join(
            f'<span class="tech">{_esc(t.get("name",""))}'
            + (f' <b>{_esc(t["version"])}</b>' if t.get("version") else "")
            + "</span>"
            for t in r.technologies
        )
        return f"""
<div class="subcard">
  <h3>{_t('tech_stack')}</h3>
  <div class="techrow">{chips}</div>
</div>"""

    def _cve(self, r: TargetResult) -> str:
        cve_findings = [f for f in r.findings if f.category.startswith("Known Vulnerabilities")]
        if not cve_findings:
            return ""
        rows = []
        for f in cve_findings[:25]:
            m = f.meta
            refs = m.get("references", [])
            reflink = (
                f'<a href="{_esc(refs[0])}" target="_blank" rel="noopener">ref</a>'
                if refs else ""
            )
            rows.append(f"""
<tr>
  <td><span class="sev" style="background:{SEVERITY_COLORS.get(f.severity,'#888')}">{_esc(f.severity)}</span></td>
  <td class="mono">{_esc(m.get('cve',''))} {reflink}</td>
  <td>{_esc(m.get('technology',''))} {_esc(m.get('version',''))}</td>
  <td>{_esc(m.get('cvss','n/a'))}</td>
  <td>{_esc(round(m.get('epss',0.0),3))}</td>
  <td><div class="pbar"><div style="width:{int(m.get('exploit_priority',0)*100)}%"></div></div></td>
</tr>""")
        return f"""
<div class="subcard">
  <h3>{_t('cve')}</h3>
  <div class="tablescroll"><table class="cvetable">
    <thead><tr><th></th><th>CVE</th><th>{_t('tech_stack')}</th><th>{_t('cvss')}</th><th>{_t('epss')}</th><th>{_t('priority')}</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table></div>
</div>"""

    def _attack_surface(self, r: TargetResult) -> str:
        if not r.endpoints:
            return ""
        eps = sorted(r.endpoints, key=lambda e: (not (e.params or e.forms), e.url))
        rows = []
        for e in eps[:60]:
            params = ", ".join(e.params) if e.params else "—"
            forms = len(e.forms)
            rows.append(f"""
<tr>
  <td class="mono">{_esc(e.method)}</td>
  <td class="mono urlcell">{_esc(e.url)}</td>
  <td>{_esc(params)}</td>
  <td>{forms}</td>
</tr>""")
        return f"""
<div class="subcard">
  <h3>{_t('attack_surface')} <span class="muted">({len(r.endpoints)} {_esc(L['endpoints'][0])})</span></h3>
  <div class="tablescroll"><table class="eptable">
    <thead><tr><th>Method</th><th>URL</th><th>{_t('params')}</th><th>{_t('forms')}</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table></div>
</div>"""

    def _findings(self, r: TargetResult) -> str:
        if not r.findings:
            return f'<div class="subcard"><p class="ok">✓ {_t("no_findings")}</p></div>'
        # Group by category, sort categories by worst severity, findings by severity.
        cats: dict[str, list[Finding]] = {}
        for f in r.findings:
            cats.setdefault(f.category, []).append(f)

        def cat_rank(items):
            return min(SEVERITY_ORDER.get(f.severity, 9) for f in items)

        ordered = sorted(cats.items(), key=lambda kv: cat_rank(kv[1]))
        blocks = [f'<div class="subcard"><h3>{_t("findings")}</h3>']
        for cat, items in ordered:
            items.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
            blocks.append(f'<h4 class="catname">{_esc(cat)} <span class="muted">({len(items)})</span></h4>')
            for f in items:
                blocks.append(self._finding_card(f))
        blocks.append("</div>")
        return "".join(blocks)

    def _finding_card(self, f: Finding) -> str:
        vmap = {
            "confirmed": ("confirmed", "conf-ok"),
            "false_positive": ("false_positive", "conf-fp"),
            "unverified": ("unverified", "conf-un"),
        }
        vkey, vcls = vmap.get(f.validation, ("unverified", "conf-un"))
        conf_pct = int(f.confidence * 100)
        val_badge = f'<span class="vbadge {vcls}">{_t(vkey)}</span>' if f.source in ("agent", "browser", "active") else ""
        evidence = (
            f'<div class="frow"><span class="fk">{_t("evidence")}</span>'
            f'<span class="fv mono">{_esc(f.evidence)}</span></div>'
            if f.evidence else ""
        )
        loc = (
            f'<div class="frow"><span class="fk">{_t("location")}</span>'
            f'<span class="fv mono">{_esc(f.location)}</span></div>'
            if f.location else ""
        )
        tags = []
        if f.meta.get("cwe"):
            title = _esc(f.meta.get("cwe_name", ""))
            tags.append(f'<span class="tag cwe" title="{title}">{_esc(f.meta["cwe"])}</span>')
        if f.meta.get("owasp"):
            title = _esc(f.meta.get("owasp_name", ""))
            tags.append(f'<span class="tag owasp" title="{title}">{_esc(f.meta["owasp"])} {title}</span>')
        tags_html = f'<div class="tags">{"".join(tags)}</div>' if tags else ""
        fix = ""
        if f.meta.get("fix"):
            lang = _esc(f.meta.get("fix_lang", ""))
            fix = (
                f'<div class="frow"><span class="fk">{_t("fix")}</span>'
                f'<span class="fv"><pre class="fix" data-lang="{lang}">'
                f'<code>{_esc(f.meta["fix"])}</code></pre></span></div>'
            )
        return f"""
<div class="finding" style="--sev:{SEVERITY_COLORS.get(f.severity,'#888')}">
  <div class="finding-head">
    <span class="sev">{_esc(f.severity)}</span>
    <span class="finding-title">{_esc(f.issue)}</span>
    {val_badge}
  </div>
  {tags_html}
  <div class="finding-body">
    {loc}
    <div class="frow"><span class="fk">{_t('impact')}</span><span class="fv">{_esc(f.impact)}</span></div>
    <div class="frow"><span class="fk">{_t('recommendation')}</span><span class="fv">{_esc(f.recommendation)}</span></div>
    {fix}
    {evidence}
    <div class="frow"><span class="fk">{_t('confidence')}</span>
      <span class="fv"><span class="confbar"><span style="width:{conf_pct}%"></span></span> {conf_pct}%</span></div>
  </div>
</div>"""

    def _methodology(self) -> str:
        return f"""
<section class="card">
  <h2>{_t('methodology')}</h2>
  {_bi(
    "The target was crawled to map its attack surface, fingerprinted for known "
    "technologies, correlated against the NVD/EPSS CVE databases, and probed with "
    "an adaptive agent that selects payloads based on each response. Candidate "
    "findings were re-validated with proof-of-concept checks to reduce false positives.",
    "ระบบทำการ crawl เป้าหมายเพื่อทำแผนผังพื้นผิวการโจมตี ตรวจจับเทคโนโลยีที่ใช้ "
    "เทียบกับฐานข้อมูลช่องโหว่ NVD/EPSS และทดสอบด้วยเอเจนต์ที่เลือก payload "
    "ตามการตอบสนองแต่ละครั้ง จากนั้นยืนยันผลด้วย PoC เพื่อลดผลบวกลวง",
  )}
</section>"""

    def _disclaimer(self) -> str:
        return f"""
<section class="card disclaimer">
  <h2>{_t('disclaimer')}</h2>
  {_bi(
    "This report is intended solely for authorized security testing of systems "
    "owned or explicitly permitted by the requester. Do not use these findings or "
    "techniques against systems you do not own or lack written permission to test. "
    "Results are point-in-time and provided without warranty.",
    "รายงานนี้จัดทำขึ้นเพื่อการทดสอบความปลอดภัยของระบบที่ผู้ร้องขอเป็นเจ้าของหรือได้รับอนุญาตอย่างชัดเจนเท่านั้น "
    "ห้ามนำผลหรือเทคนิคไปใช้กับระบบที่ไม่ได้เป็นเจ้าของหรือไม่ได้รับอนุญาตเป็นลายลักษณ์อักษร "
    "ผลลัพธ์เป็นข้อมูล ณ ช่วงเวลาที่ตรวจสอบและไม่มีการรับประกันใด ๆ",
  )}
  <p class="foot">© {datetime.now().year} {_esc(cfg.COMPANY_NAME)} · {_esc(cfg.TOOL_NAME)} {_esc(cfg.TOOL_VERSION)}</p>
</section>"""

    def _script(self) -> str:
        return f"<script>{_JS}</script>"


# --------------------------------------------------------------------------
# Static assets (inlined). Kept as module constants for readability.
# --------------------------------------------------------------------------

_CSS = """
:root{
  --bg:#f5f7fb; --panel:#ffffff; --panel2:#f0f3f9; --text:#1a2230; --muted:#5c6b82;
  --border:#e2e8f0; --accent:#4f46e5; --shadow:0 2px 14px rgba(20,30,60,.06);
  --radius:16px; --maxw:1080px;
}
[data-theme="dark"]{
  --bg:#0e1420; --panel:#161e2e; --panel2:#1e2740; --text:#e8edf6; --muted:#9fb0c8;
  --border:#28324a; --accent:#8b93ff; --shadow:0 2px 18px rgba(0,0,0,.35);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0; background:var(--bg); color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans Thai","Sarabun",sans-serif;
  font-size:18px; line-height:1.7; -webkit-font-smoothing:antialiased;
}
.wrap{max-width:var(--maxw); margin:0 auto; padding:28px 20px 80px}
h1{font-size:2.4rem; line-height:1.2; margin:.2em 0}
h2{font-size:1.65rem; margin:.2em 0 .6em; letter-spacing:-.01em}
h3{font-size:1.25rem; margin:1.1em 0 .5em}
h4{font-size:1.08rem; margin:1em 0 .4em}
a{color:var(--accent)}
.topbar{
  position:sticky; top:0; z-index:20; display:flex; justify-content:space-between;
  align-items:center; gap:16px; padding:12px 22px; background:var(--panel);
  border-bottom:1px solid var(--border); backdrop-filter:saturate(1.2) blur(6px);
}
.brand{font-weight:700; font-size:1.15rem}
.brandname{margin-left:4px}
.controls{display:flex; gap:20px; align-items:center; flex-wrap:wrap}
.ctrl{display:flex; align-items:center; gap:8px}
.ctrl-label{font-size:.8rem; color:var(--muted); text-transform:uppercase; letter-spacing:.06em}
.seg{display:inline-flex; border:1px solid var(--border); border-radius:999px; overflow:hidden}
.seg button{
  border:0; background:transparent; color:var(--muted); padding:7px 13px;
  font-size:.9rem; cursor:pointer; font-family:inherit;
}
.seg button.active{background:var(--accent); color:#fff}
.themebtn{
  border:1px solid var(--border); background:var(--panel2); color:var(--text);
  width:42px; height:42px; border-radius:12px; font-size:1.2rem; cursor:pointer;
}
.hero{padding:26px 0 6px}
.lead{color:var(--muted); font-size:1.15rem; margin:.2em 0 1em}
.meta{display:flex; flex-wrap:wrap; gap:10px 26px}
.meta .k{color:var(--muted); margin-right:8px; font-size:.9rem; text-transform:uppercase; letter-spacing:.05em}
.meta .v{font-weight:600}
.card{
  background:var(--panel); border:1px solid var(--border); border-radius:var(--radius);
  padding:26px 28px; margin:22px 0; box-shadow:var(--shadow);
}
.subcard{
  background:var(--panel2); border:1px solid var(--border); border-radius:12px;
  padding:18px 20px; margin:16px 0;
}
.note{color:var(--muted); font-size:.92rem; border-left:3px solid var(--accent); padding-left:12px}
.muted{color:var(--muted)}
.statgrid{display:grid; grid-template-columns:repeat(3,1fr); gap:16px; margin:8px 0 18px}
.stat{
  display:flex; flex-direction:column; align-items:center; gap:10px;
  background:var(--panel2); border:1px solid var(--border); border-radius:14px; padding:20px;
}
.stat-label{color:var(--muted); font-size:.9rem; text-transform:uppercase; letter-spacing:.05em; text-align:center}
.bignum{font-size:2.8rem; font-weight:800}
.bigpill{color:#fff; font-weight:700; padding:10px 20px; border-radius:999px; font-size:1.3rem}
.gauge{
  --pct:0; width:120px; height:120px; border-radius:50%;
  background:conic-gradient(var(--gcol) calc(var(--pct)*1%), var(--border) 0);
  display:grid; place-items:center;
}
.gauge-inner{
  width:88px; height:88px; border-radius:50%; background:var(--panel2);
  display:flex; align-items:baseline; justify-content:center; gap:2px;
}
.gauge-num{font-size:2rem; font-weight:800}
.gauge-den{color:var(--muted); font-size:.9rem}
.bars{display:flex; flex-direction:column; gap:12px}
.bar-row{display:grid; grid-template-columns:90px 1fr 42px; align-items:center; gap:12px}
.bar-label{font-weight:600}
.bar-track{background:var(--panel2); border-radius:999px; height:16px; overflow:hidden; border:1px solid var(--border)}
.bar-fill{height:100%; border-radius:999px; min-width:2px; transition:width .5s}
.bar-count{text-align:right; font-variant-numeric:tabular-nums; font-weight:700}
/* by-category scores + donut */
.topic-charts{display:grid; grid-template-columns:1.35fr .9fr; gap:26px; align-items:start}
.topic-bars{display:flex; flex-direction:column; gap:16px}
.topic-row{display:flex; flex-direction:column; gap:6px}
.topic-head{display:flex; justify-content:space-between; align-items:baseline; gap:12px}
.topic-name{font-weight:600}
.topic-score{font-weight:800; font-size:1.15rem; font-variant-numeric:tabular-nums}
.topic-den{color:var(--muted); font-weight:600; font-size:.8rem}
.topic-track{background:var(--panel2); border:1px solid var(--border); border-radius:999px; height:14px; overflow:hidden}
.topic-fill{height:100%; border-radius:999px; min-width:3px; transition:width .6s ease}
.topic-sub{display:flex; flex-wrap:wrap; gap:6px 14px; align-items:center; min-height:20px}
.sevdot{display:inline-flex; align-items:center; gap:6px; font-size:.82rem; color:var(--muted)}
.sevdot i{width:9px; height:9px; border-radius:50%; background:var(--c); display:inline-block}
.passed-pill{font-size:.82rem; font-weight:700; color:#16a34a; background:#22c55e1a; border:1px solid #22c55e40; border-radius:999px; padding:2px 12px}
.donut-wrap{background:var(--panel2); border:1px solid var(--border); border-radius:14px; padding:18px 18px 20px}
.donut-title{margin:0 0 10px; font-size:1.05rem}
.donut-flex{display:flex; align-items:center; gap:18px; flex-wrap:wrap; justify-content:center}
.donut{width:150px; height:150px; flex:0 0 auto}
.donut circle{transition:opacity .2s}
.donut:hover circle{opacity:.55}
.donut circle:hover{opacity:1}
.donut-num{font-size:34px; font-weight:800; text-anchor:middle; fill:var(--text)}
.donut-cap{font-size:12px; text-anchor:middle; fill:var(--muted); text-transform:uppercase; letter-spacing:.05em}
.donut-check{font-size:46px; text-anchor:middle; fill:#22c55e}
.donut-legend{display:flex; flex-direction:column; gap:7px; min-width:150px}
.dlg-row{display:grid; grid-template-columns:14px 1fr auto; align-items:center; gap:9px; font-size:.9rem}
.dlg-dot{width:12px; height:12px; border-radius:3px; display:inline-block}
.dlg-name{color:var(--text)}
.dlg-val{color:var(--muted); font-variant-numeric:tabular-nums; font-weight:600}
@media(max-width:720px){.topic-charts{grid-template-columns:1fr}}
.target-stats,.reg-line{display:flex; flex-wrap:wrap; gap:10px; margin:10px 0}
.chip{
  background:var(--panel2); border:1px solid var(--border); border-radius:999px;
  padding:6px 14px; font-size:.92rem;
}
.turl{word-break:break-all}
.reg-badge{padding:3px 10px; border-radius:999px; font-size:.85rem; font-weight:700; margin-left:8px}
.reg-up{background:#22c55e22; color:#16a34a}
.reg-down{background:#ef444422; color:#dc2626}
.reg-flat{background:var(--panel2); color:var(--muted)}
.spark{width:100%; height:90px; display:block}
.techrow{display:flex; flex-wrap:wrap; gap:8px}
.tech{background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:6px 12px; font-size:.92rem}
.tablescroll{overflow-x:auto}
table{border-collapse:collapse; width:100%; font-size:.92rem}
th,td{text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top}
th{color:var(--muted); font-size:.82rem; text-transform:uppercase; letter-spacing:.04em}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.85rem}
.urlcell{max-width:360px; word-break:break-all}
.sev{color:#fff; font-weight:700; padding:2px 10px; border-radius:6px; font-size:.8rem; display:inline-block}
.pbar{background:var(--panel); border:1px solid var(--border); border-radius:6px; height:12px; width:90px; overflow:hidden}
.pbar>div{height:100%; background:var(--accent)}
.catname{border-bottom:2px solid var(--border); padding-bottom:6px}
.finding{
  border:1px solid var(--border); border-left:5px solid var(--sev); border-radius:12px;
  padding:16px 18px; margin:12px 0; background:var(--panel);
}
.finding-head{display:flex; align-items:center; gap:12px; flex-wrap:wrap}
.finding-head .sev{background:var(--sev)}
.finding-title{font-weight:700; font-size:1.05rem}
.finding-body{margin-top:10px; display:flex; flex-direction:column; gap:8px}
.frow{display:grid; grid-template-columns:150px 1fr; gap:12px}
.fk{color:var(--muted); font-size:.85rem; text-transform:uppercase; letter-spacing:.04em}
.fv{word-break:break-word}
.confbar{display:inline-block; width:120px; height:10px; background:var(--panel2); border:1px solid var(--border); border-radius:999px; overflow:hidden; vertical-align:middle}
.confbar>span{display:block; height:100%; background:var(--accent)}
.tags{display:flex; flex-wrap:wrap; gap:8px; margin-top:8px}
.tag{padding:2px 10px; border-radius:6px; font-size:.75rem; font-weight:700; border:1px solid var(--border); cursor:help}
.tag.cwe{background:#6366f122; color:#6366f1}
.tag.owasp{background:#0ea5e922; color:#0284c7}
pre.fix{margin:.2em 0 0; padding:12px 14px; background:var(--panel2); border:1px solid var(--border); border-radius:8px; overflow-x:auto; font-size:.86rem; line-height:1.45}
pre.fix code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; white-space:pre}
pre.fix::before{content:attr(data-lang); display:block; color:var(--muted); font-size:.7rem; text-transform:uppercase; letter-spacing:.06em; margin-bottom:6px}
.vbadge{padding:2px 10px; border-radius:999px; font-size:.78rem; font-weight:700}
.conf-ok{background:#22c55e22; color:#16a34a}
.conf-fp{background:#94a3b822; color:var(--muted)}
.conf-un{background:#f59e0b22; color:#d97706}
.ok{color:#16a34a; font-weight:600}
.disclaimer{font-size:.95rem}
.foot{color:var(--muted); font-size:.85rem; margin-top:16px; text-align:center}
.bi p{margin:.4em 0}
/* language visibility */
html[data-lang="en"] .th{display:none}
html[data-lang="th"] .en{display:none}
html[data-lang="both"] .i18n .en::after{content:" / "; color:var(--muted)}
html[data-lang="both"] .bi .th{color:var(--muted); font-size:.96em}
@media(max-width:720px){
  body{font-size:16px}
  h1{font-size:1.9rem}
  .statgrid{grid-template-columns:1fr}
  .frow{grid-template-columns:1fr}
  .topbar{flex-direction:column; align-items:flex-start}
}
@media print{
  .topbar{display:none} .card{box-shadow:none; break-inside:avoid}
  html{--bg:#fff}
}
"""

_JS = """
(function(){
  var root=document.documentElement;
  // Theme: respect saved choice, else OS preference.
  var saved=localStorage.getItem('audit-theme');
  if(saved){root.setAttribute('data-theme',saved);}
  else if(window.matchMedia&&matchMedia('(prefers-color-scheme:dark)').matches){root.setAttribute('data-theme','dark');}
  function syncThemeBtn(){document.getElementById('themebtn').textContent=root.getAttribute('data-theme')==='dark'?'☀️':'🌙';}
  document.getElementById('themebtn').addEventListener('click',function(){
    var t=root.getAttribute('data-theme')==='dark'?'light':'dark';
    root.setAttribute('data-theme',t); localStorage.setItem('audit-theme',t); syncThemeBtn();
  });
  syncThemeBtn();
  // Language segmented control.
  var seg=document.getElementById('langseg');
  var savedLang=localStorage.getItem('audit-lang'); if(savedLang){root.setAttribute('data-lang',savedLang);}
  function syncLangBtns(){
    var cur=root.getAttribute('data-lang');
    seg.querySelectorAll('button').forEach(function(b){b.classList.toggle('active',b.getAttribute('data-lang')===cur);});
  }
  seg.addEventListener('click',function(e){
    var b=e.target.closest('button'); if(!b)return;
    var l=b.getAttribute('data-lang'); root.setAttribute('data-lang',l);
    localStorage.setItem('audit-lang',l); syncLangBtns();
  });
  syncLangBtns();
})();
"""


def write_report(
    results: list[TargetResult],
    summary: dict,
    timeseries: dict,
    config,
) -> str:
    import os

    html_str = HtmlReport(config).render(results, summary, timeseries)
    path = config.report_path
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_str)
    return path
