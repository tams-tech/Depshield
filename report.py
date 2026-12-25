"""Dependency risk report rendering (text, Markdown, HTML, CSV, JSON)."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path

from .models import RiskReport


def render_text(report: RiskReport) -> str:
    s = report.summary
    lines = [
        f"DepShield Risk Report — {Path(report.scan.root).name}",
        f"Lookup mode: {report.mode} | Generated: {report.generated_at}",
        "",
        f"Dependencies: {s.total_dependencies} ({s.direct_dependencies} direct) | "
        f"Vulnerable packages: {s.vulnerable_dependencies}",
        f"Findings: {s.total_findings} (Critical {s.critical}, High {s.high}, "
        f"Medium {s.medium}, Low {s.low}, Unknown {s.unknown})",
        f"Overall risk: {s.overall_risk_score:.1f}/100 ({s.risk_level})",
        "",
        "Top findings:",
    ]
    for f in report.findings[:15]:
        cve = ", ".join(f.vulnerability.cve_ids) or f.vulnerability.id
        lines.append(
            f"  [{f.severity:<8}] {f.dependency.coordinate:<42} {cve:<18} "
            f"CVSS {f.cvss_score if f.cvss_score is not None else 'n/a':<4} "
            f"risk {f.risk_score:>5.1f}  fix: {f.fix_version or 'none'}"
        )
        lines.append(f"      {f.recommendation}")
    for warning in report.warnings:
        lines.append(f"Warning: {warning}")
    return "\n".join(lines)


def render_markdown(report: RiskReport) -> str:
    s = report.summary
    lines = [
        f"# DepShield Dependency Risk Report — {Path(report.scan.root).name}",
        "",
        f"*Generated: {report.generated_at} | Lookup mode: `{report.mode}`*",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total dependencies | {s.total_dependencies} |",
        f"| Direct dependencies | {s.direct_dependencies} |",
        f"| Vulnerable packages | {s.vulnerable_dependencies} |",
        f"| Total findings | {s.total_findings} |",
        f"| Critical / High / Medium / Low | {s.critical} / {s.high} / {s.medium} / {s.low} |",
        f"| Overall risk score | {s.overall_risk_score:.1f}/100 ({s.risk_level}) |",
        f"| Findings with known fix | {s.fixable_findings} |",
        "",
        "## Findings",
        "",
        "| Severity | Package | Version | Advisory / CVE | CVSS | Risk | Fix |",
        "| --- | --- | --- | --- | ---: | ---: | --- |",
    ]
    for f in report.findings:
        cve = ", ".join(f.vulnerability.cve_ids) or f.vulnerability.id
        cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "n/a"
        lines.append(
            f"| {f.severity} | {f.dependency.name} | {f.matched_version} | {cve} | "
            f"{cvss} | {f.risk_score:.1f} | {f.fix_version or '—'} |"
        )
    if not report.findings:
        lines.append("| — | No vulnerabilities found | — | — | — | — | — |")
    lines.extend(["", "## Recommendations", ""])
    for f in report.findings:
        lines.append(f"- **{f.dependency.coordinate}** ({f.vulnerability.id}): {f.recommendation}")
    if not report.findings:
        lines.append("- All scanned dependencies with known versions are clear in the active vulnerability database.")
    if report.warnings:
        lines.extend(["", "## Warnings", ""] + [f"- {w}" for w in report.warnings])
    return "\n".join(lines) + "\n"


def render_html(report: RiskReport) -> str:
    s = report.summary
    rows = []
    for f in report.findings:
        cve = html.escape(", ".join(f.vulnerability.cve_ids) or f.vulnerability.id)
        cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "n/a"
        rows.append(
            "<tr>"
            f"<td><span class='badge {f.severity.lower()}'>{html.escape(f.severity)}</span></td>"
            f"<td>{html.escape(f.dependency.name)}</td>"
            f"<td>{html.escape(f.matched_version)}</td>"
            f"<td>{html.escape(f.dependency.ecosystem)}</td>"
            f"<td>{cve}</td>"
            f"<td>{cvss}</td>"
            f"<td>{f.risk_score:.1f}</td>"
            f"<td>{html.escape(f.fix_version or 'none')}</td>"
            f"<td>{html.escape(f.recommendation)}</td>"
            "</tr>"
        )
    body = "\n".join(rows) or "<tr><td colspan='9'>No vulnerabilities found.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>DepShield Report</title>
<style>
body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 32px; color: #0f172a; background: #f8fafc; }}
h1 {{ margin-bottom: 4px; }} .meta {{ color: #64748b; font-size: 13px; }}
.cards {{ display: flex; gap: 16px; flex-wrap: wrap; margin: 24px 0; }}
.card {{ background: white; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px 22px; min-width: 150px; }}
.card .value {{ font-size: 26px; font-weight: 700; }} .card .label {{ font-size: 12px; color: #64748b; text-transform: uppercase; }}
table {{ border-collapse: collapse; width: 100%; background: white; border-radius: 10px; overflow: hidden; }}
th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #e2e8f0; font-size: 13px; }}
th {{ background: #0f172a; color: white; }}
.badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
.critical {{ background: #fee2e2; color: #b91c1c; }} .high {{ background: #ffedd5; color: #c2410c; }}
.medium {{ background: #fef9c3; color: #a16207; }} .low {{ background: #dbeafe; color: #1d4ed8; }}
.unknown {{ background: #f1f5f9; color: #475569; }}
</style></head><body>
<h1>DepShield Dependency Risk Report</h1>
<div class="meta">{html.escape(report.scan.root)} • Generated {html.escape(report.generated_at)} • Mode: {html.escape(report.mode)}</div>
<div class="cards">
  <div class="card"><div class="value">{s.total_dependencies}</div><div class="label">Dependencies</div></div>
  <div class="card"><div class="value">{s.vulnerable_dependencies}</div><div class="label">Vulnerable packages</div></div>
  <div class="card"><div class="value">{s.total_findings}</div><div class="label">Findings</div></div>
  <div class="card"><div class="value">{s.overall_risk_score:.1f}/100</div><div class="label">Overall risk ({html.escape(s.risk_level)})</div></div>
</div>
<table><thead><tr><th>Severity</th><th>Package</th><th>Version</th><th>Ecosystem</th>
<th>Advisory</th><th>CVSS</th><th>Risk</th><th>Fix</th><th>Recommendation</th></tr></thead>
<tbody>{body}</tbody></table>
</body></html>
"""


def render_csv(report: RiskReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["severity", "package", "version", "ecosystem", "direct", "advisory", "cve", "cvss", "risk_score", "blast_radius", "fixed_version", "source", "recommendation"]
    )
    for f in report.findings:
        writer.writerow(
            [
                f.severity,
                f.dependency.name,
                f.matched_version,
                f.dependency.ecosystem,
                f.dependency.direct,
                f.vulnerability.id,
                ";".join(f.vulnerability.cve_ids),
                f.cvss_score if f.cvss_score is not None else "",
                f.risk_score,
                f.blast_radius,
                f.fix_version or "",
                f.dependency.source,
                f.recommendation,
            ]
        )
    return buf.getvalue()


def write_report(report: RiskReport, output: str | Path, fmt: str | None = None) -> Path:
    """Write a report in the requested format inferred from the extension."""
    path = Path(output)
    fmt = (fmt or path.suffix.lstrip(".") or "json").lower()
    renderers = {
        "json": lambda r: json.dumps(r.to_dict(), indent=2),
        "md": render_markdown,
        "markdown": render_markdown,
        "html": render_html,
        "csv": render_csv,
        "txt": render_text,
        "text": render_text,
    }
    if fmt not in renderers:
        raise ValueError(f"Unsupported report format: {fmt}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(renderers[fmt](report), encoding="utf-8")
    return path
