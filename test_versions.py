"""Tests for version comparison and OSV range evaluation."""

from depshield.versions import compare_versions, extract_fixed_versions, find_smallest_fix, is_version_affected, version_in_range


def test_pep440_comparison():
    assert compare_versions("2.31.0", "2.28.1", "PyPI") == 1
    assert compare_versions("1.0.0rc1", "1.0.0", "PyPI") == -1
    assert compare_versions("2.2.0", "2.2", "PyPI") == 0
    assert compare_versions("0", "0.0.1", "PyPI") == -1


def test_semver_comparison():
    assert compare_versions("4.17.21", "4.17.20", "npm") == 1
    assert compare_versions("1.6.0-beta.1", "1.6.0", "npm") == -1
    assert compare_versions("2.15.0", "2.14.1", "Maven") == 1


def test_osv_range_events():
    rng = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}
    assert version_in_range("2.28.1", rng, "PyPI") is True
    assert version_in_range("2.31.0", rng, "PyPI") is False

    bounded = {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.7"}]}
    assert version_in_range("1.26.15", bounded, "PyPI") is False
    assert version_in_range("2.0.5", bounded, "PyPI") is True
    assert version_in_range("2.1.0", bounded, "PyPI") is False

    last_affected = {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.2.5"}]}
    assert version_in_range("1.2.5", last_affected, "PyPI") is True
    assert version_in_range("1.2.6", last_affected, "PyPI") is False


def test_affected_wrapper_and_fixed_version_selection():
    record = {
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "urllib3"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.26.18"}]}],
                "versions": ["1.20.0"],
            }
        ]
    }
    assert is_version_affected("1.26.15", record, "PyPI") is True
    assert is_version_affected("1.26.18", record, "PyPI") is False
    assert is_version_affected("1.20.0", record, "PyPI") is True
    fixed = extract_fixed_versions(record)
    assert fixed == ["1.26.18"]
    assert find_smallest_fix("1.26.15", fixed, "PyPI") == "1.26.18"
    assert find_smallest_fix("1.26.18", fixed, "PyPI") is None
