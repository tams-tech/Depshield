"""Command-line interface for DepShield.

Examples:
    python -m depshield.cli scan data/sample_projects/vulnerable_app --offline
    python -m depshield.cli report data/sample_projects/vulnerable_app --format html --output report.html
    python -m depshield.cli sbom data/sample_projects/vulnerable_app --output bom.cdx.json
    python -m depshield.cli demo
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import DepShieldConfig
from .osv import OSVClient
from .report import render_csv, render_html, render_markdown, render_text, write_report
from .risk import RiskAnalyzer, render_dependency_mermaid
from .sbom import write_sbom
from .scanner import DependencyScanner


def assess(path: str | Path, config: DepShieldConfig):
    """Run the complete scan -> vulnerability lookup -> risk analysis pipeline."""
    scan = DependencyScanner(path, config).scan()
    client = OSVClient(config)
    lookups = client.lookup_all(list(scan.dependencies.values()))
    report = RiskAnalyzer().build_report(scan, lookups, mode=client.mode, warnings=client.warnings)
    return report


def cmd_scan(args: argparse.Namespace) -> int:
    config = DepShieldConfig(offline=args.offline)
    report = assess(args.path, config)
    fmt = args.format
    if fmt == "json":
        text = json.dumps(report.to_dict(), indent=2)
    elif fmt in {"md", "markdown"}:
        text = render_markdown(report)
    elif fmt == "html":
        text = render_html(report)
    elif fmt == "csv":
        text = render_csv(report)
    elif fmt == "mermaid":
        text = render_dependency_mermaid(report.scan, report)
    else:
        text = render_text(report)
    if args.output:
        write_report(report, args.output, fmt=fmt if fmt in {"json", "html", "csv", "md", "markdown", "text", "txt"} else None)
        print(f"Wrote {args.output}")
    else:
        print(text)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    config = DepShieldConfig(offline=args.offline)
    report = assess(args.path, config)
    output = args.output or f"depshield_report.{args.format}"
    write_report(report, output, fmt=args.format)
    print(f"Wrote {output}")
    print(render_text(report).splitlines()[0:7][-1])
    return 0


def cmd_sbom(args: argparse.Namespace) -> int:
    config = DepShieldConfig(offline=args.offline)
    report = assess(args.path, config)
    output = args.output or "bom.cdx.json"
    write_sbom(report.scan, output, report.findings)
    print(f"Wrote CycloneDX 1.5 SBOM to {output} ({report.summary.total_dependencies} components, "
          f"{len(report.findings)} vulnerabilities)")
    return 0


def cmd_samples(_args: argparse.Namespace) -> int:
    samples = DepShieldConfig().samples_dir
    print("Bundled sample projects:")
    for path in sorted(samples.iterdir()):
        if path.is_dir():
            files = [p.name for p in sorted(path.iterdir()) if p.is_file()]
            print(f"  {path.name:<20} {', '.join(files)}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    config = DepShieldConfig(offline=args.offline)
    samples = config.samples_dir
    for project in sorted(samples.iterdir()):
        if not project.is_dir():
            continue
        report = assess(project, config)
        s = report.summary
        print(f"\n=== {project.name} ({report.mode}) ===")
        print(f"  {s.total_dependencies} dependencies | {s.vulnerable_dependencies} vulnerable | "
              f"{s.total_findings} findings | risk {s.overall_risk_score:.1f}/100 ({s.risk_level})")
        for f in report.findings[:5]:
            cve = ", ".join(f.vulnerability.cve_ids) or f.vulnerability.id
            print(f"    [{f.severity:<8}] {f.dependency.coordinate:<38} {cve:<16} "
                  f"risk {f.risk_score:>5.1f} -> fix {f.fix_version or 'none'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="depshield", description="Software Dependency Risk & Vulnerability Analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="Scan a project and print the risk report")
    p.add_argument("path", nargs="?", default=".", help="Project directory")
    p.add_argument("--offline", action="store_true", help="Use bundled vulnerability fixtures only")
    p.add_argument("--format", choices=["text", "json", "markdown", "html", "csv", "mermaid"], default="text")
    p.add_argument("--output", default=None, help="Write output to file")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("report", help="Generate a dependency risk report file")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--format", choices=["json", "markdown", "html", "csv"], default="html")
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("sbom", help="Generate a CycloneDX 1.5 SBOM")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--output", default="bom.cdx.json")
    p.set_defaults(func=cmd_sbom)

    p = sub.add_parser("samples", help="List bundled sample projects")
    p.set_defaults(func=cmd_samples)

    p = sub.add_parser("demo", help="Assess all bundled sample projects")
    p.add_argument("--offline", action="store_true")
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
