"""Core domain models for dependencies, vulnerabilities, findings, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "UNKNOWN": 0}

ECOSYSTEM_PURL_TYPE = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "go": "golang",
    "nuget": "nuget",
    "crates.io": "cargo",
    "rubygems": "gem",
    "composer": "composer",
}


def normalize_ecosystem(raw: str | None) -> str:
    """Canonicalize ecosystem names to OSV vocabulary."""
    value = (raw or "unknown").strip().lower()
    aliases = {
        "python": "PyPI",
        "pypi": "PyPI",
        "pip": "PyPI",
        "js": "npm",
        "node": "npm",
        "nodejs": "npm",
        "npm": "npm",
        "maven": "Maven",
        "java": "Maven",
        "go": "Go",
        "golang": "Go",
        "nuget": "NuGet",
        "dotnet": "NuGet",
        "cargo": "crates.io",
        "rust": "crates.io",
        "crates.io": "crates.io",
        "rubygems": "RubyGems",
        "gem": "RubyGems",
        "composer": "Packagist",
    }
    return aliases.get(value, raw.strip() if raw else "Unknown")


def dep_key(name: str, ecosystem: str) -> str:
    """Stable identity for a package within an ecosystem."""
    return f"{normalize_ecosystem(ecosystem).lower()}::{name.strip().lower()}"


def build_purl(name: str, version: str | None, ecosystem: str) -> str:
    """Build a package URL (purl) for SBOM interoperability."""
    eco = normalize_ecosystem(ecosystem)
    purl_type = ECOSYSTEM_PURL_TYPE.get(eco.lower(), eco.lower())
    if eco.lower() == "maven" and ":" in name:
        namespace, artifact = name.split(":", 1)
        name_part = f"{quote(namespace)}/{quote(artifact)}"
    elif eco.lower() == "npm" and name.startswith("@"):
        name_part = "%40" + quote(name[1:], safe="/")
    else:
        name_part = quote(name, safe="/")
    return f"pkg:{purl_type}/{name_part}" + (f"@{quote(version)}" if version else "")


@dataclass
class Dependency:
    """One resolved package found in a manifest, lockfile, or SBOM."""

    name: str
    version: str | None
    ecosystem: str
    source: str
    direct: bool = True
    spec: str | None = None
    purl: str | None = None
    dependencies: list[str] = field(default_factory=list)  # keys of child dependencies

    def __post_init__(self) -> None:
        self.ecosystem = normalize_ecosystem(self.ecosystem)
        self.purl = self.purl or build_purl(self.name, self.version, self.ecosystem)

    @property
    def key(self) -> str:
        return dep_key(self.name, self.ecosystem)

    @property
    def coordinate(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "source": self.source,
            "direct": self.direct,
            "spec": self.spec,
            "purl": self.purl,
            "dependencies": self.dependencies,
            "key": self.key,
        }


@dataclass
class ScanResult:
    """All dependencies and relationships discovered in a project directory."""

    root: str
    dependencies: dict[str, Dependency] = field(default_factory=dict)
    edges: list[tuple[str, str]] = field(default_factory=list)  # (parent_key, child_key)
    sources: list[str] = field(default_factory=list)

    def add(self, dep: Dependency) -> None:
        existing = self.dependencies.get(dep.key)
        if existing is None:
            self.dependencies[dep.key] = dep
        else:
            # Prefer exact versions and direct declarations over transitive ones.
            if dep.version and not existing.version:
                existing.version = dep.version
                existing.purl = build_purl(existing.name, dep.version, existing.ecosystem)
            if dep.direct:
                existing.direct = True
                existing.source = dep.source
            if dep.spec:
                existing.spec = dep.spec
            for child in dep.dependencies:
                if child not in existing.dependencies:
                    existing.dependencies.append(child)
            dep = existing
        if dep.source not in self.sources:
            self.sources.append(dep.source)

    def add_edge(self, parent: str, child: str) -> None:
        edge = (parent, child)
        if edge not in self.edges:
            self.edges.append(edge)
        parent_dep = self.dependencies.get(parent)
        if parent_dep and child not in parent_dep.dependencies:
            parent_dep.dependencies.append(child)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "sources": self.sources,
            "dependencies": [d.to_dict() for d in self.dependencies.values()],
            "edges": [{"from": a, "to": b} for a, b in self.edges],
        }


@dataclass
class Vulnerability:
    """An OSV-style vulnerability record with affected version ranges."""

    id: str
    package_name: str
    ecosystem: str
    summary: str = ""
    details: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    ranges: list[dict[str, Any]] = field(default_factory=list)
    affected_versions: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str | None = None
    withdrawn: str | None = None

    @property
    def cve_ids(self) -> list[str]:
        return [a for a in self.aliases if a.startswith("CVE-")]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "package_name": self.package_name,
            "ecosystem": self.ecosystem,
            "summary": self.summary,
            "details": self.details,
            "aliases": self.aliases,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "ranges": self.ranges,
            "affected_versions": self.affected_versions,
            "fixed_versions": self.fixed_versions,
            "references": self.references,
            "published": self.published,
            "withdrawn": self.withdrawn,
        }


@dataclass
class VulnerabilityFinding:
    """A matched (dependency, vulnerability) pair enriched with risk context."""

    dependency: Dependency
    vulnerability: Vulnerability
    matched_version: str
    severity: str
    cvss_score: float | None
    risk_score: float
    blast_radius: int
    fix_version: str | None
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.dependency.name,
            "version": self.matched_version,
            "ecosystem": self.dependency.ecosystem,
            "direct": self.dependency.direct,
            "source": self.dependency.source,
            "vulnerability_id": self.vulnerability.id,
            "cve_ids": self.vulnerability.cve_ids,
            "summary": self.vulnerability.summary,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.vulnerability.cvss_vector,
            "risk_score": round(self.risk_score, 1),
            "blast_radius": self.blast_radius,
            "fixed_version": self.fix_version,
            "recommendation": self.recommendation,
            "references": self.vulnerability.references,
        }


@dataclass
class RiskSummary:
    """Aggregate risk numbers for a project."""

    total_dependencies: int = 0
    direct_dependencies: int = 0
    vulnerable_dependencies: int = 0
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unknown: int = 0
    overall_risk_score: float = 0.0
    risk_level: str = "LOW"
    fixable_findings: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_dependencies": self.total_dependencies,
            "direct_dependencies": self.direct_dependencies,
            "vulnerable_dependencies": self.vulnerable_dependencies,
            "total_findings": self.total_findings,
            "by_severity": {
                "CRITICAL": self.critical,
                "HIGH": self.high,
                "MEDIUM": self.medium,
                "LOW": self.low,
                "UNKNOWN": self.unknown,
            },
            "overall_risk_score": round(self.overall_risk_score, 1),
            "risk_level": self.risk_level,
            "fixable_findings": self.fixable_findings,
        }


@dataclass
class RiskReport:
    """Complete output of a DepShield assessment."""

    scan: ScanResult
    findings: list[VulnerabilityFinding]
    summary: RiskSummary
    mode: str = "offline"
    generated_at: str = ""
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "lookup_mode": self.mode,
            "warnings": self.warnings,
            "summary": self.summary.to_dict(),
            "scan": self.scan.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }
