from security_audit.cve import (
    _parse_version,
    _vcmp,
    _version_affected,
    _matches_version,
)


def test_parse_version():
    assert _parse_version("1.7.1") == (1, 7, 1)
    assert _parse_version("2.0") == (2, 0)
    assert _parse_version("nginx") == ()


def test_vcmp_ordering():
    assert _vcmp((1, 7, 1), (1, 7, 2)) == -1
    assert _vcmp((1, 8), (1, 7, 9)) == 1
    assert _vcmp((1, 7), (1, 7, 0)) == 0  # zero-padding


def test_version_affected_within_range():
    cpe = {"versionStartIncluding": "1.0.0", "versionEndExcluding": "1.9.0"}
    assert _version_affected("1.7.1", cpe) is True
    assert _version_affected("1.9.0", cpe) is False  # end is exclusive
    assert _version_affected("0.9.0", cpe) is False  # below start


def test_version_affected_exact_cpe_when_no_range():
    cpe = {"criteria": "cpe:2.3:a:jquery:jquery:1.7.1:*:*:*:*:*:*:*"}
    assert _version_affected("1.7.1", cpe) is True
    assert _version_affected("1.7.2", cpe) is False


def test_version_affected_skips_wildcard_all_versions():
    # "*" as the version is too broad and must not match (false-positive guard).
    cpe = {"criteria": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*"}
    assert _version_affected("1.7.1", cpe) is False


def test_matches_version_end_to_end():
    cve = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "1.9.0",
                            }
                        ]
                    }
                ]
            }
        ]
    }
    assert _matches_version("jquery", "1.7.1", cve) is True
    assert _matches_version("jquery", "3.0.0", cve) is False
    assert _matches_version("bootstrap", "1.7.1", cve) is False  # wrong product
