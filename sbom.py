"""CycloneDX 1.5 SBOM generation with optional vulnerability annotations."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import RiskReport, ScanResult, VulnerabilityFinding


def generate_cyclonedx_sbom(
    scan: ScanResult,
    findings: list[VulnerabilityFinding] | None = None,
    project_name: str | None = None,
) -> dict[str, Any]:
    """Produce a CycloneDX 1.5 JSON document from a scan result."""
    findings = findings or []
    serial = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"depshield::{scan.root}"))
    root_ref = "depshield-root"
    components = []
    for dep in scan.dependencies.values():
        if dep.ecosystem == "root":
            continue
        components.append(
            {
                "type": "library",
                "bom-ref": dep.key,
                "name": dep.name,
                "version": dep.version or "unknown",
                "purl": dep.purl,
                "scope": "required" if dep.direct else "optional",
                "properties": [
                    {"name": "depshield:source", "value": dep.source},
                    {"name": "depshield:ecosystem", "value": dep.ecosystem},
                ],
            }
        )

    dependencies = []
    for dep in scan.dependencies.values():
        depends_on = list(dep.dependencies)
        if dep.ecosystem == "root":
            depends_on = [d.key for d in scan.dependencies.values() if d.direct and d.ecosystem != "root"]
        dependencies.append({"ref": root_ref if dep.ecosystem == "root" else dep.key, "dependsOn": depends_on})

    vulnerabilities = []
    for finding in findings:
        ratings = []
        if finding.cvss_score is not None:
            ratings.append(
                {
                    "source": {"name": "OSV"},
                    "score": finding.cvss_score,
                    "severity": finding.severity.lower(),
                    "method": "CVSSv31",
                    "vector": finding.vulnerability.cvss_vector,
                }
            )
        vulnerabilities.append(
            {
                "bom-ref": f"{finding.vulnerability.id}-{finding.dependency.key}",
                "id": finding.vulnerability.id,
                "description": finding.vulnerability.summary,
                "ratings": ratings,
                "affects": [{"ref": finding.dependency.key}],
                "properties": [
                    {"name": "depshield:fix_version", "value": finding.fix_version or "none"},
                    {"name": "depshield:risk_score", "value": str(finding.risk_score)},
                ],
                "recommendation": finding.recommendation,
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "DepShield", "name": "depshield", "version": "1.0.0"}],
            "component": {
                "type": "application",
                "name": project_name or Path(scan.root).name,
                "bom-ref": root_ref,
            },
        },
        "components": components,
        "dependencies": dependencies,
        "vulnerabilities": vulnerabilities,
    }


def write_sbom(scan: ScanResult, output: str | Path, findings: list[VulnerabilityFinding] | None = None) -> Path:
    """Write a CycloneDX SBOM JSON file."""
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(generate_cyclonedx_sbom(scan, findings), indent=2), encoding="utf-8")
    return path


def sbom_from_report(report: RiskReport) -> dict[str, Any]:
    return generate_cyclonedx_sbom(report.scan, report.findings)
