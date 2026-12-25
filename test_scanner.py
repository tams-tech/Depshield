"""Tests for manifest, lockfile, and SBOM scanning."""

import json

from depshield.models import build_purl
from depshield.scanner import DependencyScanner


def test_scanner_parses_all_sample_formats(vulnerable_scan):
    sources = set(vulnerable_scan.sources)
    assert "requirements.txt" in sources
    assert "pyproject.toml" in sources
    assert "Pipfile.lock" in sources
    assert "package.json" in sources
    assert "package-lock.json" in sources
    assert "pom.xml" in sources
    assert "bom.cdx.json" in sources
    deps = [d for d in vulnerable_scan.dependencies.values() if d.ecosystem != "root"]
    assert len(deps) >= 22
    assert any(d.ecosystem == "Maven" and d.name == "org.apache.logging.log4j:log4j-core" for d in deps)
    assert any(d.name == "django" and d.version == "4.2.7" for d in deps)


def test_lockfile_transitive_edges(vulnerable_scan):
    edges = set(vulnerable_scan.edges)
    assert ("npm::express", "npm::dot-prop") in edges
    assert ("npm::dot-prop", "npm::minimist") in edges
    assert ("npm::axios", "npm::follow-redirects") in edges
    dot_prop = vulnerable_scan.dependencies["npm::dot-prop"]
    assert dot_prop.direct is False
    assert dot_prop.version == "5.1.0"


def test_pom_property_resolution(vulnerable_scan):
    log4j = vulnerable_scan.dependencies["maven::org.apache.logging.log4j:log4j-core"]
    assert log4j.version == "2.14.1"


def test_purl_generation_for_scoped_and_maven():
    assert build_purl("@babel/core", "7.0.0", "npm") == "pkg:npm/%40babel/core@7.0.0"
    assert build_purl("org.apache.commons:commons-text", "1.9", "Maven") == (
        "pkg:maven/org.apache.commons/commons-text@1.9"
    )


def test_spdx_sbom_parsing(tmp_path, config):
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-requests",
                "name": "requests",
                "versionInfo": "2.28.1",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.28.1"}],
            }
        ],
        "relationships": [],
    }
    (tmp_path / "bom.spdx.json").write_text(json.dumps(sbom), encoding="utf-8")
    scan = DependencyScanner(tmp_path, config).scan()
    dep = scan.dependencies["pypi::requests"]
    assert dep.version == "2.28.1"
    assert dep.ecosystem == "PyPI"
