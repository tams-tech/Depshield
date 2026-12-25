"""Dependency risk scoring, blast-radius analysis, and graph visualization."""

from __future__ import annotations

import html
from datetime import datetime, timezone

import networkx as nx

from .models import Dependency, RiskReport, RiskSummary, SEVERITY_ORDER, ScanResult, Vulnerability, VulnerabilityFinding
from .versions import find_smallest_fix

DEFAULT_SEVERITY_SCORE = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5, "INFO": 0.0, "UNKNOWN": 5.0}


class RiskAnalyzer:
    """Convert vulnerability matches into prioritized, context-aware findings."""

    def build_report(
        self,
        scan: ScanResult,
        lookups: dict[str, list[Vulnerability]],
        mode: str = "offline",
        warnings: list[str] | None = None,
    ) -> RiskReport:
        graph = nx.DiGraph()
        graph.add_nodes_from(scan.dependencies.keys())
        graph.add_edges_from(scan.edges)

        findings: list[VulnerabilityFinding] = []
        for key, dep in scan.dependencies.items():
            if dep.ecosystem == "root":
                continue
            ancestors = nx.ancestors(graph, key) - {"root::" + scan.root.replace("\\", "/").rsplit("/", 1)[-1].lower()}
            # Exclude synthetic project root nodes from the blast radius count.
            blast_radius = sum(1 for a in ancestors if not a.startswith("root::"))
            if dep.direct:
                blast_radius += 1
            for vuln in lookups.get(key, []):
                if vuln.withdrawn:
                    continue
                cvss = vuln.cvss_score if vuln.cvss_score is not None else DEFAULT_SEVERITY_SCORE.get(
                    vuln.severity.upper(), 5.0
                )
                severity = vuln.severity.upper()
                risk_score = self.score_dependency(dep, severity, cvss, blast_radius, bool(vuln.fixed_versions))
                fix_version = find_smallest_fix(dep.version or "", vuln.fixed_versions, dep.ecosystem)
                recommendation = (
                    f"Upgrade {dep.name} from {dep.version} to {fix_version} or later."
                    if fix_version
                    else "No fixed release listed; review the advisory for a workaround or replace the package."
                )
                findings.append(
                    VulnerabilityFinding(
                        dependency=dep,
                        vulnerability=vuln,
                        matched_version=dep.version or "",
                        severity=severity,
                        cvss_score=vuln.cvss_score,
                        risk_score=risk_score,
                        blast_radius=blast_radius,
                        fix_version=fix_version,
                        recommendation=recommendation,
                    )
                )

        # OSV returns both GHSA and PYSEC records for the same CVE; collapse
        # duplicates per dependency so severity counts are not inflated.
        deduped: dict[tuple[str, str], VulnerabilityFinding] = {}
        for finding in findings:
            canonical = finding.vulnerability.cve_ids[0] if finding.vulnerability.cve_ids else finding.vulnerability.id
            key = (finding.dependency.key, canonical)
            existing = deduped.get(key)
            if existing is None or finding.risk_score > existing.risk_score or (
                finding.risk_score == existing.risk_score
                and (finding.cvss_score or 0) > (existing.cvss_score or 0)
            ):
                deduped[key] = finding
        findings = sorted(deduped.values(), key=lambda f: (f.risk_score, f.cvss_score or 0), reverse=True)
        summary = self.summarize(scan, findings)
        return RiskReport(
            scan=scan,
            findings=findings,
            summary=summary,
            mode=mode,
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            warnings=warnings or [],
        )

    @staticmethod
    def score_dependency(
        dep: Dependency, severity: str, cvss: float, blast_radius: int, has_fix: bool
    ) -> float:
        """Blend CVSS severity with exposure (direct/transitive) and blast radius."""
        base = cvss * 10
        direct_bonus = 6 if dep.direct else 0
        blast_bonus = min(15, blast_radius * 3)
        no_fix_penalty = 0 if has_fix else 5
        return round(min(100.0, base + direct_bonus + blast_bonus + no_fix_penalty), 1)

    @staticmethod
    def summarize(scan: ScanResult, findings: list[VulnerabilityFinding]) -> RiskSummary:
        deps = [d for d in scan.dependencies.values() if d.ecosystem != "root"]
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        for finding in findings:
            key = finding.severity if finding.severity in counts else "UNKNOWN"
            counts[key] += 1

        unique_risks: dict[str, float] = {}
        for finding in findings:
            k = finding.dependency.key
            unique_risks[k] = max(unique_risks.get(k, 0.0), finding.risk_score)

        if not unique_risks:
            overall = 0.0
        else:
            scores = sorted(unique_risks.values(), reverse=True)
            avg_top = sum(scores[:5]) / min(5, len(scores))
            overall = round(min(100.0, 0.6 * scores[0] + 0.4 * avg_top + min(10, len(findings))), 1)

        level = (
            "CRITICAL" if overall >= 75 else
            "HIGH" if overall >= 50 else
            "MEDIUM" if overall >= 25 else
            "LOW" if overall > 0 else
            "MINIMAL"
        )
        return RiskSummary(
            total_dependencies=len(deps),
            direct_dependencies=sum(1 for d in deps if d.direct),
            vulnerable_dependencies=len(unique_risks),
            total_findings=len(findings),
            critical=counts["CRITICAL"],
            high=counts["HIGH"],
            medium=counts["MEDIUM"],
            low=counts["LOW"],
            unknown=counts["UNKNOWN"],
            overall_risk_score=overall,
            risk_level=level,
            fixable_findings=sum(1 for f in findings if f.fix_version),
        )


SEVERITY_COLOR = {
    "CRITICAL": ("#fee2e2", "#dc2626"),
    "HIGH": ("#ffedd5", "#ea580c"),
    "MEDIUM": ("#fef9c3", "#ca8a04"),
    "LOW": ("#dbeafe", "#2563eb"),
    "UNKNOWN": ("#f1f5f9", "#64748b"),
}


def render_dependency_graph(scan: ScanResult, report: RiskReport | None = None, max_nodes: int = 45) -> str:
    """Render a layered SVG dependency graph with vulnerable nodes highlighted."""
    worst: dict[str, str] = {}
    if report:
        for finding in report.findings:
            key = finding.dependency.key
            current = worst.get(key)
            if current is None or SEVERITY_ORDER.get(finding.severity, 0) > SEVERITY_ORDER.get(current, 0):
                worst[key] = finding.severity

    all_deps = sorted(
        scan.dependencies.values(),
        key=lambda d: (d.key in worst, d.direct, d.name),
        reverse=True,
    )
    nodes = all_deps[:max_nodes]
    allowed = {d.key for d in nodes}
    edges = [(a, b) for a, b in scan.edges if a in allowed and b in allowed]

    graph = nx.DiGraph()
    graph.add_nodes_from(allowed)
    graph.add_edges_from(edges)
    try:
        depths = nx.shortest_path_length(graph, source=next((d.key for d in nodes if d.ecosystem == "root"), None))
    except (nx.NetworkXError, StopIteration, TypeError):
        depths = {key: 0 for key in allowed}

    layers: dict[int, list[str]] = {}
    for key in allowed:
        depths.setdefault(key, 0)
        layers.setdefault(depths[key], []).append(key)

    box_w, box_h, h_gap, v_gap = 230, 54, 50, 22
    pos: dict[str, tuple[float, float]] = {}
    for depth, keys in sorted(layers.items()):
        for idx, key in enumerate(sorted(keys)):
            pos[key] = (depth * (box_w + h_gap) + 20, idx * (box_h + v_gap) + 20)
    max_depth = max((d for d, _ in pos.values()), default=0)
    svg_w = int(max_depth + box_w + 40)
    svg_h = int(max((y for _, y in pos.values()), default=0) + box_h + 40)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{svg_w}" height="{svg_h}" '
        f'viewBox="0 0 {svg_w} {svg_h}" font-family="Segoe UI, Arial, sans-serif">'
    ]
    for parent, child in edges:
        x1, y1 = pos[parent]
        x2, y2 = pos[child]
        parts.append(
            f'<path d="M {x1 + box_w} {y1 + box_h / 2} C {x1 + box_w + 25} {y1 + box_h / 2}, '
            f'{x2 - 25} {y2 + box_h / 2}, {x2} {y2 + box_h / 2}" '
            f'fill="none" stroke="#94a3b8" stroke-width="1.5"/>'
        )
    for dep in nodes:
        x, y = pos[dep.key]
        sev = worst.get(dep.key)
        fill, stroke = SEVERITY_COLOR.get(sev, ("#f1f5f9", "#64748b")) if sev else ("#eff6ff", "#3b82f6" if dep.direct else "#94a3b8")
        title = dep.name if dep.ecosystem == "root" else dep.coordinate
        label = (title[:32] + "…") if len(title) > 32 else title
        badge = f"  • {sev}" if sev else ("  • direct" if dep.direct else "")
        parts.append(
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="8" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
        )
        parts.append(f'<text x="{x + 10}" y="{y + 22}" font-size="11.5" font-weight="600" fill="#0f172a">{html.escape(label)}</text>')
        parts.append(f'<text x="{x + 10}" y="{y + 40}" font-size="10" fill="#475569">{html.escape(dep.ecosystem + badge)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def render_dependency_mermaid(scan: ScanResult, report: RiskReport | None = None) -> str:
    """Render a Mermaid dependency flowchart."""
    worst = {f.dependency.key: f.severity for f in report.findings} if report else {}
    lines = ["flowchart LR"]
    for key, dep in scan.dependencies.items():
        node_id = "N" + "".join(ch if ch.isalnum() else "_" for ch in key)[:40]
        label = html.escape(dep.coordinate if dep.ecosystem != "root" else dep.name).replace('"', "'")
        sev = worst.get(key)
        lines.append(f'  {node_id}["{label}"]')
        if sev in SEVERITY_COLOR:
            lines.append(f"  classDef {sev.lower()} fill:{SEVERITY_COLOR[sev][0]},stroke:{SEVERITY_COLOR[sev][1]}")
            lines.append(f"  class {node_id} {sev.lower()}")
    id_map = {"N" + "".join(ch if ch.isalnum() else "_" for ch in key)[:40]: key for key in scan.dependencies}
    for parent, child in scan.edges:
        p = "N" + "".join(ch if ch.isalnum() else "_" for ch in parent)[:40]
        c = "N" + "".join(ch if ch.isalnum() else "_" for ch in child)[:40]
        if p in id_map and c in id_map:
            lines.append(f"  {p} --> {c}")
    return "\n".join(dict.fromkeys(lines))
