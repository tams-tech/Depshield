"""Tests for offline vulnerability lookup, OSV parsing, and cache fallback."""

from depshield.models import Dependency
from depshield.osv import OSVClient, OfflineVulnerabilityDB, parse_osv_vulnerability


def test_offline_db_finds_known_vulnerabilities():
    db = OfflineVulnerabilityDB()
    dep = Dependency("requests", "2.28.1", "PyPI", "requirements.txt")
    matches = db.lookup(dep)
    assert len(matches) == 1
    assert "CVE-2023-32681" in matches[0].aliases
    assert matches[0].fixed_versions == ["2.31.0"]
    assert matches[0].cvss_score == 6.1


def test_offline_db_ignores_patched_version():
    db = OfflineVulnerabilityDB()
    assert db.lookup(Dependency("requests", "2.32.3", "PyPI", "requirements.txt")) == []


def test_parse_osv_record_severity_and_cvss():
    record = {
        "id": "GHSA-test",
        "aliases": ["CVE-2024-0001"],
        "summary": "Test issue",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"severity": "CRITICAL"},
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "minimist"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}],
            }
        ],
    }
    vuln = parse_osv_vulnerability(record)
    assert vuln.severity == "CRITICAL"
    assert vuln.cvss_score == 9.8
    assert vuln.fixed_versions == ["1.2.6"]


def test_offline_mode_client():
    client = OSVClient(offline=True)
    deps = [
        Dependency("org.apache.logging.log4j:log4j-core", "2.14.1", "Maven", "pom.xml"),
        Dependency("safe-pkg", "1.0.0", "PyPI", "requirements.txt"),
    ]
    lookups = client.lookup_all(deps)
    assert client.mode == "offline"
    assert any("CVE-2021-44228" in v.aliases for v in lookups[deps[0].key])
    assert lookups[deps[1].key] == []


def test_network_failure_falls_back_to_fixtures(monkeypatch, tmp_path, config):
    import depshield.osv as osv_module

    def fail(*_args, **_kwargs):
        raise osv_module.requests.ConnectionError("offline")

    monkeypatch.setattr(osv_module.requests, "post", fail)
    config.cache_dir = tmp_path / "cache"
    client = OSVClient(config, offline=False)
    matches = client.lookup(Dependency("lodash", "4.17.20", "npm", "package.json"))
    assert client.mode == "hybrid"
    assert client.warnings
    assert any("CVE-2021-23337" in v.aliases for v in matches)
