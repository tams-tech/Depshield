"""Tests for CVSS v3.1 base score calculation."""

from depshield.cvss import cvss31_base_score, severity_from_score


def test_log4shell_base_score():
    score = cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert score == 10.0
    assert severity_from_score(score) == "CRITICAL"


def test_requests_proxy_leak_base_score():
    score = cvss31_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N")
    assert score == 6.1
    assert severity_from_score(score) == "MEDIUM"


def test_no_impact_and_invalid_vector():
    assert cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss31_base_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P") is None
    assert severity_from_score(None) == "UNKNOWN"
