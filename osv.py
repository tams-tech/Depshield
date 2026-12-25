"""OSV vulnerability lookup with offline fixtures and on-disk caching.

The client speaks the OSV REST API (``POST /v1/query``) and falls back to a
bundled OSV-shaped fixture database when offline or when the API is unreachable.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import requests

from .config import DepShieldConfig
from .cvss import VECTOR_PATTERN, cvss31_base_score, severity_from_score
from .models import Dependency, Vulnerability, normalize_ecosystem
from .versions import extract_fixed_versions, is_version_affected


class OfflineVulnerabilityDB:
    """Local OSV-shaped vulnerability dataset for air-gapped demos and tests."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else DepShieldConfig().fixtures_path
        self.records: list[dict[str, Any]] = []
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.records = data.get("vulnerabilities", data if isinstance(data, list) else [])

    def lookup(self, dep: Dependency) -> list[Vulnerability]:
        if not dep.version:
            return []
        matches = []
        for record in self.records:
            if not self._matches_package(record, dep):
                continue
            if is_version_affected(dep.version, record, dep.ecosystem):
                matches.append(parse_osv_vulnerability(record))
        return matches

    @staticmethod
    def _matches_package(record: dict, dep: Dependency) -> bool:
        affected = record.get("affected") or [record]
        for entry in affected:
            pkg = entry.get("package") or {}
            name = pkg.get("name") or record.get("package_name")
            eco = pkg.get("ecosystem") or record.get("ecosystem")
            if name and name.lower() != dep.name.lower():
                continue
            if eco and normalize_ecosystem(eco).lower() != dep.ecosystem.lower():
                continue
            return True
        return False


def parse_osv_vulnerability(record: dict[str, Any]) -> Vulnerability:
    """Convert an OSV API record into the internal :class:`Vulnerability` model."""
    affected = record.get("affected") or [record]
    ranges: list[dict] = []
    versions: list[str] = []
    package_name = record.get("package_name", "")
    ecosystem = record.get("ecosystem", "")
    for entry in affected:
        pkg = entry.get("package") or {}
        if not package_name:
            package_name = pkg.get("name", "")
        if not ecosystem:
            ecosystem = normalize_ecosystem(pkg.get("ecosystem"))
        ranges.extend(entry.get("ranges") or [])
        versions.extend(entry.get("versions") or [])

    cvss_score: float | None = None
    cvss_vector: str | None = None
    for sev in record.get("severity") or []:
        score_str = str(sev.get("score", ""))
        vector_match = VECTOR_PATTERN.search(score_str)
        if vector_match:
            cvss_vector = vector_match.group(0)
            cvss_score = cvss31_base_score(cvss_vector)
            break
    if cvss_score is None and record.get("cvss_score") is not None:
        cvss_score = float(record["cvss_score"])
    if cvss_vector is None and record.get("cvss_vector"):
        cvss_vector = record["cvss_vector"]

    severity_aliases = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NONE": "INFO"}
    db_severity = (record.get("database_specific") or {}).get("severity")
    db_severity = severity_aliases.get(str(db_severity).upper(), str(db_severity).upper()) if db_severity else ""
    # Prefer the computed CVSS band when a vector is available so severity
    # always agrees with the displayed numeric score, then fall back to OSV.
    severity = severity_from_score(cvss_score) if cvss_score is not None else db_severity
    if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        severity = "UNKNOWN"

    return Vulnerability(
        id=record.get("id", "UNKNOWN"),
        package_name=package_name,
        ecosystem=normalize_ecosystem(ecosystem),
        summary=record.get("summary", ""),
        details=record.get("details", ""),
        aliases=list(record.get("aliases") or []),
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        ranges=ranges,
        affected_versions=list(dict.fromkeys(versions)),
        fixed_versions=extract_fixed_versions(record),
        references=[r.get("url", "") for r in record.get("references") or [] if r.get("url")],
        published=record.get("published"),
        withdrawn=record.get("withdrawn"),
    )


class OSVClient:
    """Query the OSV API with local cache and offline fallback."""

    def __init__(self, config: DepShieldConfig | None = None, offline: bool | None = None):
        self.config = config or DepShieldConfig()
        if offline is not None:
            self.config.offline = offline
        self.offline_db = OfflineVulnerabilityDB(self.config.fixtures_path)
        self.mode = "offline" if self.config.offline else "live"
        self.warnings: list[str] = []

    def _cache_path(self, dep: Dependency) -> Path:
        key = f"{dep.ecosystem.lower()}|{dep.name.lower()}|{dep.version or ''}"
        digest = hashlib.sha256(key.encode()).hexdigest()[:20]
        return self.config.cache_dir / f"{digest}.json"

    def lookup(self, dep: Dependency) -> list[Vulnerability]:
        if not dep.version:
            return []
        if self.config.offline:
            return self.offline_db.lookup(dep)

        cache_path = self._cache_path(dep)
        if self.config.use_cache and cache_path.exists():
            try:
                payload = json.loads(cache_path.read_text(encoding="utf-8"))
                return self._filter_records(payload.get("vulns", []), dep)
            except (OSError, ValueError):
                pass

        try:
            response = requests.post(
                f"{self.config.api_url}/query",
                json={
                    "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                    "version": dep.version,
                },
                timeout=self.config.timeout,
            )
            response.raise_for_status()
            vulns = response.json().get("vulns", [])
            if self.config.use_cache:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps({"vulns": vulns}), encoding="utf-8")
            return self._filter_records(vulns, dep)
        except requests.RequestException as exc:
            warning = f"OSV API unavailable ({exc.__class__.__name__}); using offline vulnerability fixtures."
            if warning not in self.warnings:
                self.warnings.append(warning)
            self.mode = "hybrid" if self.mode == "live" else "offline"
            return self.offline_db.lookup(dep)

    def lookup_all(self, dependencies: list[Dependency]) -> dict[str, list[Vulnerability]]:
        results: dict[str, list[Vulnerability]] = {}
        for dep in dependencies:
            if dep.ecosystem == "root":
                continue
            results[dep.key] = self.lookup(dep)
        return results

    def _filter_records(self, records: list[dict], dep: Dependency) -> list[Vulnerability]:
        matches = []
        for record in records:
            if record.get("withdrawn"):
                continue
            if is_version_affected(dep.version, record, dep.ecosystem):
                matches.append(parse_osv_vulnerability(record))
        return matches
