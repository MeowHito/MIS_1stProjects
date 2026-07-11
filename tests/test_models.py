from security_audit.models import (
    Finding,
    calculate_security_score,
    get_risk_level,
    severity_counts,
)


def _f(severity):
    return Finding(issue="x", severity=severity, category="c")


def test_perfect_score_when_no_findings():
    assert calculate_security_score([]) == 100
    assert get_risk_level(100)[0] == "Low Risk"


def test_score_deducts_by_severity_weight():
    # One Critical (20) + one High (10) -> 100 - 30.
    assert calculate_security_score([_f("Critical"), _f("High")]) == 70


def test_score_floors_at_zero():
    assert calculate_security_score([_f("Critical")] * 10) == 0


def test_risk_bands():
    assert get_risk_level(95)[0] == "Low Risk"
    assert get_risk_level(75)[0] == "Medium Risk"
    assert get_risk_level(55)[0] == "High Risk"
    assert get_risk_level(10)[0] == "Critical Risk"


def test_severity_counts():
    counts = severity_counts([_f("High"), _f("High"), _f("Low")])
    assert counts["High"] == 2
    assert counts["Low"] == 1
    assert counts["Critical"] == 0


def test_finding_roundtrip_preserves_unknown_keys_in_meta():
    d = Finding(issue="x", severity="Low", category="c").as_dict()
    d["novel_key"] = "kept"
    restored = Finding.from_dict(d)
    assert restored.meta["novel_key"] == "kept"
