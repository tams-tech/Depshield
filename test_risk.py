"""Tests for risk scoring, blast radius, and graph visualization."""

from depshield.risk import RiskAnalyzer, render_dependency_graph, render_dependency_mermaid


def test_vulnerable_report_summary_and_ranking(vulnerable_report):
    s = vulnerable_report.summary
    assert s.total_dependencies >= 22
    assert s.vulnerable_dependencies >= 15
    assert s.total_findings == s.critical + s.high + s.medium + s.low + s.unknown
    assert s.overall_risk_score > 75
    assert s.risk_level == "CRITICAL"
    assert vulnerable_report.findings[0].risk_score >= vulnerable_report.findings[-1].risk_score
    assert all(0 <= f.risk_score <= 100 for f in vulnerable_report.findings)


def test_blast_radius_and_recommendations(vulnerable_report):
    minimist = next(f for f in vulnerable_report.findings if f.dependency.name == "minimist")
    assert minimist.blast_radius >= 2
    assert minimist.fix_version == "1.2.6"
    assert "Upgrade minimist" in minimist.recommendation
    log4j = next(f for f in vulnerable_report.findings if "log4j-core" in f.dependency.name)
    assert log4j.cvss_score == 10.0
    assert log4j.risk_score == 100.0


def test_cve_deduplication(vulnerable_report):
    keys = [(f.dependency.key, tuple(f.vulnerability.cve_ids)) for f in vulnerable_report.findings]
    assert len(keys) == len(set(keys))


def test_graph_rendering(vulnerable_report):
    svg = render_dependency_graph(vulnerable_report.scan, vulnerable_report)
    assert svg.startswith("<svg")
    assert "minimist" in svg
    mermaid = render_dependency_mermaid(vulnerable_report.scan, vulnerable_report)
    assert mermaid.startswith("flowchart LR")
    assert "classDef critical" in mermaid
