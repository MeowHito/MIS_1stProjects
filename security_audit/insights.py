"""LLM-generated bilingual executive narrative.

Produces a short executive summary in both English and Thai. Falls back to a
deterministic template (also bilingual) when no LLM is available, so the report
is never blank.
"""

from __future__ import annotations

from .models import (
    Finding,
    calculate_security_score,
    get_risk_level,
    severity_counts,
)


def generate_summary(llm, all_findings: list[Finding]) -> dict[str, str]:
    score = calculate_security_score(all_findings)
    risk_label, _ = get_risk_level(score)
    counts = severity_counts(all_findings)

    if llm and llm.available and all_findings:
        top = sorted(all_findings, key=lambda f: f.confidence, reverse=True)[:15]
        bullet = "\n".join(f"- [{f.severity}] {f.issue} @ {f.location}" for f in top)
        system = (
            "You are a senior application security consultant writing an executive "
            "summary for a report the client will read. Be concrete and calm."
        )
        prompt = (
            f"Security score: {score}/100 ({risk_label}). "
            f"Counts: {counts}.\nTop findings:\n{bullet}\n\n"
            "Write a 3-4 sentence executive summary of the risk and the single most "
            "important remediation priority. Then translate the SAME summary into "
            "natural Thai.\n"
            'Return JSON: {"en": "<english>", "th": "<thai>"}'
        )
        data = llm.chat_json(prompt, system=system, max_tokens=700)
        en = (data or {}).get("en", "").strip()
        th = (data or {}).get("th", "").strip()
        if en and th:
            return {"en": en, "th": th}

    return _fallback_summary(score, risk_label, counts, len(all_findings))


def _fallback_summary(score, risk_label, counts, total) -> dict[str, str]:
    if total == 0:
        return {
            "en": "No vulnerabilities were detected in the tested scope. Maintain "
            "current controls and re-scan after each significant change.",
            "th": "ไม่พบช่องโหว่ในขอบเขตที่ทดสอบ ควรคงมาตรการรักษาความปลอดภัยเดิมไว้ "
            "และสแกนซ้ำหลังมีการเปลี่ยนแปลงสำคัญทุกครั้ง",
        }
    crit_high = counts["Critical"] + counts["High"]
    en = (
        f"The assessment scored {score}/100 ({risk_label}) across {total} finding(s), "
        f"including {counts['Critical']} critical and {counts['High']} high-severity "
        f"issue(s). {'Immediate remediation of critical/high items is advised.' if crit_high else 'Address the medium and low items during routine maintenance.'} "
        "Prioritise fixes by exploitability and re-scan to confirm."
    )
    th = (
        f"ผลการประเมินได้คะแนน {score}/100 ({risk_label}) จากทั้งหมด {total} รายการ "
        f"โดยมีระดับวิกฤต {counts['Critical']} รายการ และระดับสูง {counts['High']} รายการ "
        + (
            "ควรแก้ไขรายการวิกฤตและระดับสูงโดยด่วน"
            if crit_high
            else "ควรจัดการรายการระดับกลางและต่ำในช่วงการบำรุงรักษาตามปกติ"
        )
        + " และสแกนซ้ำเพื่อยืนยันหลังการแก้ไข"
    )
    return {"en": en, "th": th}
