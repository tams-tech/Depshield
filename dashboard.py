"""Streamlit dashboard for DepShield.

Run with:
    streamlit run depshield/dashboard.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import streamlit as st

# Streamlit executes dashboard.py as a top-level script, so bootstrap the
# package context to allow relative imports from the same core modules as the CLI.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "depshield"

from .cli import assess
from .config import DepShieldConfig
from .report import render_csv, render_html, render_markdown
from .risk import render_dependency_graph
from .sbom import generate_cyclonedx_sbom

st.set_page_config(page_title="DepShield", page_icon="🛡️", layout="wide")
st.title("🛡️ DepShield — Dependency Risk & Vulnerability Analyzer")
st.caption("SBOM & manifest scanning • OSV vulnerability lookup • CVSS risk scoring • Dependency graph")

config = DepShieldConfig()

with st.sidebar:
    st.header("Scan target")
    samples = sorted(p for p in config.samples_dir.iterdir() if p.is_dir())
    choices = [p.name for p in samples] + ["Custom path"]
    choice = st.selectbox("Sample project", choices)
    if choice == "Custom path":
        target = st.text_input("Directory to scan", value=".")
    else:
        target = str(next(p for p in samples if p.name == choice))
    offline = st.checkbox("Offline mode (bundled CVE fixtures)", value=True)
    st.caption("Disable to query the live OSV REST API with automatic offline fallback.")
    severity_filter = st.multiselect(
        "Severity filter",
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
        default=["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
    )
    scan_button = st.button("Scan project", type="primary")

if scan_button or "report" not in st.session_state:
    try:
        st.session_state["report"] = assess(target, DepShieldConfig(offline=offline))
    except Exception as exc:
        st.error(f"Scan failed: {exc}")
        st.stop()

report = st.session_state["report"]
findings = [f for f in report.findings if f.severity in severity_filter]
summary = report.summary

for warning in report.warnings:
    st.warning(warning)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Dependencies", summary.total_dependencies, f"{summary.direct_dependencies} direct")
c2.metric("Vulnerable packages", summary.vulnerable_dependencies)
c3.metric("Total findings", summary.total_findings)
c4.metric("Overall risk", f"{summary.overall_risk_score:.1f}/100", summary.risk_level)
c5.metric("Fix available", summary.fixable_findings)

tab_findings, tab_graph, tab_inventory, tab_exports = st.tabs(
    ["Vulnerability Findings", "Dependency Graph", "Dependency Inventory", "Reports & SBOM"]
)

with tab_findings:
    import pandas as pd

    st.subheader("Prioritized findings")
    if findings:
        rows = [
            {
                "Severity": f.severity,
                "Package": f.dependency.coordinate,
                "Ecosystem": f.dependency.ecosystem,
                "Advisory": ", ".join(f.vulnerability.cve_ids) or f.vulnerability.id,
                "CVSS": f.cvss_score,
                "Risk": f.risk_score,
                "Blast radius": f.blast_radius,
                "Fix": f.fix_version or "none",
                "Direct": f.dependency.direct,
            }
            for f in findings
        ]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        for f in findings:
            with st.expander(f"[{f.severity}] {f.dependency.coordinate} — {f.vulnerability.id}"):
                st.write(f.vulnerability.summary)
                st.success(f"**Recommendation:** {f.recommendation}")
                st.caption(
                    f"Source: {f.dependency.source} | Direct: {f.dependency.direct} | "
                    f"Blast radius: {f.blast_radius} | Risk score: {f.risk_score:.1f}/100"
                )
                if f.vulnerability.references:
                    st.markdown("References: " + ", ".join(f.vulnerability.references[:4]))
    else:
        st.success("No findings for the selected severity filter.")

    st.subheader("Severity distribution")
    dist = pd.DataFrame(
        {
            "Severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
            "Count": [summary.critical, summary.high, summary.medium, summary.low, summary.unknown],
        }
    )
    st.bar_chart(dist.set_index("Severity"), color="#dc2626")

with tab_graph:
    st.subheader("Dependency relationships")
    st.caption("Red/orange nodes have known vulnerabilities; blue nodes are direct dependencies.")
    st.html(f'<div style="overflow-x:auto">{render_dependency_graph(report.scan, report)}</div>')

with tab_inventory:
    import pandas as pd

    deps = [d for d in report.scan.dependencies.values() if d.ecosystem != "root"]
    rows = [
        {
            "Package": d.name,
            "Version": d.version or "unpinned",
            "Ecosystem": d.ecosystem,
            "Direct": d.direct,
            "Source": d.source,
            "PURL": d.purl,
        }
        for d in deps
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    st.caption(f"Discovered manifest / SBOM sources: {', '.join(report.scan.sources)}")

with tab_exports:
    st.subheader("Download reports")
    sbom = generate_cyclonedx_sbom(report.scan, report.findings)
    st.download_button(
        "CycloneDX SBOM (JSON)",
        data=json.dumps(sbom, indent=2),
        file_name="bom.cdx.json",
        mime="application/json",
    )
    st.download_button("Markdown report", data=render_markdown(report), file_name="depshield_report.md")
    st.download_button("HTML report", data=render_html(report), file_name="depshield_report.html", mime="text/html")
    st.download_button("Findings CSV", data=render_csv(report), file_name="depshield_findings.csv", mime="text/csv")
    st.download_button(
        "Full JSON report",
        data=json.dumps(report.to_dict(), indent=2),
        file_name="depshield_report.json",
        mime="application/json",
    )
