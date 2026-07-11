from security_audit import taxonomy
from security_audit.models import Finding


def test_known_categories_map_to_expected_ids():
    assert taxonomy.classify("SQL Injection")["cwe"] == "CWE-89"
    assert taxonomy.classify("SQL Injection")["owasp"] == "A03:2021"
    assert taxonomy.classify("Path Traversal")["cwe"] == "CWE-22"
    assert taxonomy.classify("Open Redirect / SSRF")["cwe"] == "CWE-601"


def test_unknown_category_falls_back():
    tags = taxonomy.classify("Totally Unknown Category")
    assert tags["cwe"] and tags["owasp"]


def test_annotate_fills_meta_without_clobbering():
    f = Finding(issue="x", severity="High", category="Command Injection")
    f.meta["cwe"] = "CWE-CUSTOM"  # producer already set something specific
    taxonomy.annotate(f)
    assert f.meta["cwe"] == "CWE-CUSTOM"  # preserved
    assert f.meta["owasp"] == "A03:2021"  # filled in
