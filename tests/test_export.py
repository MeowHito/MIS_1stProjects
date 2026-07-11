import json

from security_audit import export, taxonomy
from security_audit.models import Finding, TargetResult


def _sample_results():
    f1 = Finding(
        issue="Reflected XSS", severity="High", category="XSS Vulnerabilities",
        location="https://example.com?q=1", recommendation="Encode output",
        source="agent",
    )
    f2 = Finding(
        issue="Missing HSTS", severity="Medium", category="Security Headers",
        location="https://example.com",
    )
    for f in (f1, f2):
        taxonomy.annotate(f)
    return [TargetResult(url="https://example.com", findings=[f1, f2])]


def test_build_json_structure():
    doc = export.build_json(_sample_results(), {"en": "ok", "th": "โอเค"})
    assert doc["summary"]["total_findings"] == 2
    assert doc["summary"]["severity_counts"]["High"] == 1
    assert doc["targets"][0]["url"] == "https://example.com"
    # Round-trips through JSON cleanly.
    json.loads(json.dumps(doc))


def test_build_sarif_is_valid_shape():
    doc = export.build_sarif(_sample_results())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"]
    # One rule per distinct category.
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert len(rule_ids) == 2
    # Severity maps to SARIF levels.
    levels = {r["level"] for r in run["results"]}
    assert levels <= {"error", "warning", "note", "none"}
    # High severity XSS -> error.
    xss = next(r for r in run["results"] if "XSS" in r["message"]["text"])
    assert xss["level"] == "error"
    assert xss["properties"]["cwe"] == "CWE-79"


def test_write_files(tmp_path):
    results = _sample_results()
    jpath = export.write_json(results, {"en": "x", "th": "y"}, str(tmp_path / "out.json"))
    spath = export.write_sarif(results, str(tmp_path / "out.sarif"))
    assert json.load(open(jpath))["summary"]["total_findings"] == 2
    assert json.load(open(spath))["version"] == "2.1.0"
