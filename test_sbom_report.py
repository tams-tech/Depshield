"""Tests for CycloneDX SBOM generation and risk report rendering."""

import json

from depshield.report import render_csv, render_html, render_markdown, render_text, write_report
from depshield.sbom import generate_cyclonedx_sbom, write_sbom


def test_cyclonedx_sbom_structure(vulnerable_report, tmp_path):
    bom = generate_cyclonedx_sbom(vulnerable_report.scan, vulnerable_report.findings)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert len(bom["components"]) == vulnerable_report.summary.total_dependencies
    assert any(c["purl"] == "pkg:pypi/requests@2.28.1" for c in bom["components"])
    assert len(bom["vulnerabilities"]) == vulnerable_report.summary.total_findings
    assert any(d["dependsOn"] for d in bom["dependencies"])
    out = write_sbom(vulnerable_report.scan, tmp_path / "bom.cdx.json", vulnerable_report.findings)
    assert json.loads(out.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"


def test_all_report_formats(vulnerable_report, tmp_path):
    md = render_markdown(vulnerable_report)
    assert "## Summary" in md and "CVE-2021-44228" in md
    html_out = render_html(vulnerable_report)
    assert "<table>" in html_out and "CRITICAL" in html_out
    csv_out = render_csv(vulnerable_report)
    assert csv_out.startswith("severity,package,version")
    text_out = render_text(vulnerable_report)
    assert "Overall risk:" in text_out
    for fmt in ("json", "md", "html", "csv"):
        path = write_report(vulnerable_report, tmp_path / f"report.{fmt}")
        assert path.exists() and path.stat().st_size > 50
