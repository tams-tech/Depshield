"""Multi-format dependency and SBOM scanner.

Supports Python (requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock),
JavaScript (package.json, package-lock.json), Maven (pom.xml), and CycloneDX /
SPDX JSON SBOMs. All formats are normalized into a single dependency graph.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .config import DepShieldConfig
from .models import (
    ECOSYSTEM_PURL_TYPE,
    Dependency,
    ScanResult,
    dep_key,
    normalize_ecosystem,
)

REQUIREMENT_LINE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9_.\-]*)"
    r"(?:\[[^\]]*\])?\s*(?P<spec>[^;]*?)\s*(?:;.*)?$"
)
EXACT_VERSION = re.compile(r"^==\s*([A-Za-z0-9_.+\-!]+)")
PURL = re.compile(
    r"^pkg:(?P<type>[a-z0-9.+-]+)/(?P<namespace>[^/@]+/)?(?P<name>[^@]+)(?:@(?P<version>[^?]+))?"
)
PURL_TO_ECOSYSTEM = {v: k for k, v in ECOSYSTEM_PURL_TYPE.items()}


class DependencyScanner:
    """Walk a project tree and collect normalized dependencies and edges."""

    def __init__(self, root: str | Path, config: DepShieldConfig | None = None):
        self.root = Path(root).resolve()
        self.config = config or DepShieldConfig()

    def scan(self) -> ScanResult:
        result = ScanResult(root=str(self.root))
        project_root = Dependency(
            name=self.root.name,
            version=None,
            ecosystem="root",
            source=".",
            direct=True,
            purl=None,
        )
        project_root.purl = None
        result.add(project_root)

        for path in self._iter_files():
            rel = path.relative_to(self.root).as_posix()
            try:
                self._scan_file(path, rel, result)
            except (ValueError, OSError, json.JSONDecodeError, ET.ParseError, tomllib.TOMLDecodeError) as exc:
                result.sources.append(f"{rel} (parse error: {exc})")
        # Record every recognized manifest even when its packages duplicate
        # versions already discovered in another file.
        result.sources = list(dict.fromkeys(result.sources))

        # Link the synthetic project root to every direct dependency.
        for dep in list(result.dependencies.values()):
            if dep.direct and dep.ecosystem != "root":
                result.add_edge(project_root.key, dep.key)
        return result

    def _iter_files(self) -> list[Path]:
        files: list[Path] = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file():
                continue
            if any(part in self.config.skip_dirs for part in path.relative_to(self.root).parts):
                continue
            files.append(path)
        return files

    def _scan_file(self, path: Path, rel: str, result: ScanResult) -> None:
        name = path.name
        recognized = name in {
            "requirements.txt", "pyproject.toml", "Pipfile.lock", "poetry.lock",
            "package.json", "package-lock.json", "pom.xml",
        } or name.endswith((".requirements.txt", ".cdx.json", ".sbom.json")) or self._is_sbom(path)
        if not recognized:
            return
        if rel not in result.sources:
            result.sources.append(rel)
        if name == "requirements.txt" or name.endswith(".requirements.txt"):
            self._parse_requirements(path, rel, result, visited=set())
        elif name == "pyproject.toml":
            self._parse_pyproject(path, rel, result)
        elif name == "Pipfile.lock":
            self._parse_pipfile_lock(path, rel, result)
        elif name == "poetry.lock":
            self._parse_poetry_lock(path, rel, result)
        elif name == "package.json":
            self._parse_package_json(path, rel, result)
        elif name == "package-lock.json":
            self._parse_package_lock(path, rel, result)
        elif name == "pom.xml":
            self._parse_pom_xml(path, rel, result)
        elif name.endswith((".cdx.json", ".sbom.json")) or self._is_sbom(path):
            self._parse_sbom(path, rel, result)

    @staticmethod
    def _is_sbom(path: Path) -> bool:
        if path.suffix.lower() != ".json" or path.stat().st_size > 5_000_000:
            return False
        try:
            with path.open("r", encoding="utf-8") as fh:
                head = fh.read(4096)
        except OSError:
            return False
        return '"bomFormat"' in head or '"spdxVersion"' in head

    @staticmethod
    def _dependency(
        name: str,
        version: str | None,
        ecosystem: str,
        source: str,
        direct: bool = True,
        spec: str | None = None,
    ) -> Dependency:
        clean_version = version.strip().lstrip("vV=") if version else None
        clean_name = name.strip()
        return Dependency(
            name=clean_name,
            version=clean_version or None,
            ecosystem=normalize_ecosystem(ecosystem),
            source=source,
            direct=direct,
            spec=spec or (f"=={clean_version}" if clean_version else None),
        )

    def _parse_requirements(self, path: Path, rel: str, result: ScanResult, visited: set[Path]) -> None:
        if path in visited:
            return
        visited.add(path)
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("-r ") or line.startswith("--requirement "):
                target = (path.parent / line.split(maxsplit=1)[1].strip()).resolve()
                if target.exists():
                    self._parse_requirements(target, target.relative_to(self.root).as_posix(), result, visited)
                continue
            if line.startswith(("-", "git+", "http://", "https://", "file:")):
                continue
            match = REQUIREMENT_LINE.match(line)
            if not match:
                continue
            name = match.group("name")
            spec = match.group("spec").strip()
            exact = EXACT_VERSION.search(spec)
            version = exact.group(1) if exact else None
            result.add(self._dependency(name, version, "PyPI", rel, direct=True, spec=spec or None))

    def _parse_pyproject(self, path: Path, rel: str, result: ScanResult) -> None:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        for requirement in data.get("project", {}).get("dependencies", []) or []:
            self._add_pep508(requirement, rel, result)
        for group in (data.get("project", {}).get("optional-dependencies") or {}).values():
            for requirement in group or []:
                self._add_pep508(requirement, rel, result)
        poetry = data.get("tool", {}).get("poetry", {})
        for section in ("dependencies", "dev-dependencies", "group"):
            block = poetry.get(section)
            if isinstance(block, dict):
                if section == "group":
                    for sub in block.values():
                        if isinstance(sub, dict):
                            for name, spec in sub.items():
                                self._add_poetry_dep(name, spec, rel, result)
                else:
                    for name, spec in block.items():
                        self._add_poetry_dep(name, spec, rel, result)

    @staticmethod
    def _add_poetry_dep(name: str, spec: Any, rel: str, result: ScanResult) -> None:
        if name.lower() == "python":
            return
        version = None
        if isinstance(spec, str):
            exact = EXACT_VERSION.match(spec.strip())
            version = exact.group(1) if exact else None
        elif isinstance(spec, dict):
            version = spec.get("version")
        result.add(
            Dependency(
                name=name,
                version=version.strip().lstrip("vV") if version else None,
                ecosystem="PyPI",
                source=rel,
                direct=True,
                spec=str(spec) if not isinstance(spec, dict) else None,
            )
        )

    def _add_pep508(self, requirement: str, rel: str, result: ScanResult) -> None:
        match = REQUIREMENT_LINE.match(requirement)
        if not match:
            return
        spec = match.group("spec").strip()
        exact = EXACT_VERSION.search(spec)
        result.add(self._dependency(match.group("name"), exact.group(1) if exact else None, "PyPI", rel, True, spec or None))

    def _parse_pipfile_lock(self, path: Path, rel: str, result: ScanResult) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        for section in ("default", "develop"):
            for name, info in (data.get(section) or {}).items():
                version = info.get("version", "").lstrip("=") or None
                result.add(self._dependency(name, version, "PyPI", rel, direct=False, spec=info.get("version")))

    def _parse_poetry_lock(self, path: Path, rel: str, result: ScanResult) -> None:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        for pkg in data.get("package") or []:
            result.add(
                self._dependency(pkg.get("name", ""), pkg.get("version"), "PyPI", rel, direct=False)
            )

    def _parse_package_json(self, path: Path, rel: str, result: ScanResult) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name, spec in (data.get(section) or {}).items():
                version = spec if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.]+)?", str(spec)) else None
                result.add(self._dependency(name, version, "npm", rel, direct=True, spec=str(spec)))

    def _parse_package_lock(self, path: Path, rel: str, result: ScanResult) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        packages = data.get("packages")
        if isinstance(packages, dict):
            root = packages.get("", {})
            direct_names = set(root.get("dependencies", {})) | set(root.get("devDependencies", {}))
            for pkg_path, info in packages.items():
                if not pkg_path:
                    continue
                name = pkg_path.split("node_modules/")[-1]
                version = info.get("version")
                dep = self._dependency(name, version, "npm", rel, direct=name in direct_names)
                result.add(dep)
                for child in (info.get("dependencies") or {}).keys():
                    # Resolve node_modules resolution relative to current package path.
                    candidate = self._resolve_node_modules_path(packages, pkg_path, child)
                    result.add_edge(dep.key, candidate)
        else:
            def walk_deps(block: dict, parent_key: str | None = None) -> None:
                for name, info in (block or {}).items():
                    dep = self._dependency(name, info.get("version"), "npm", rel, direct=parent_key is None)
                    result.add(dep)
                    if parent_key:
                        result.add_edge(parent_key, dep.key)
                    walk_deps(info.get("dependencies") or {}, dep.key)

            walk_deps(data.get("dependencies") or {})

    @staticmethod
    def _resolve_node_modules_path(packages: dict, parent_path: str, child_name: str) -> str:
        suffix = f"node_modules/{child_name}"
        current = parent_path
        while True:
            candidate = f"{current}/{suffix}" if current else suffix
            if candidate in packages:
                return dep_key(child_name, "npm")
            if not current:
                return dep_key(child_name, "npm")
            current = current.rsplit("/node_modules/", 1)[0] if "/node_modules/" in current else ""

    def _parse_pom_xml(self, path: Path, rel: str, result: ScanResult) -> None:
        root = ET.parse(path).getroot()
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        properties = {
            elem.tag.split("}")[-1]: (elem.text or "").strip()
            for elem in root.findall("./m:properties/*", ns)
        }

        def resolve(value: str | None) -> str | None:
            if not value:
                return None
            match = re.fullmatch(r"\$\{([^}]+)\}", value.strip())
            return properties.get(match.group(1), value.strip()) if match else value.strip()

        for elem in root.findall(".//m:dependency", ns):
            group = resolve(elem.findtext("m:groupId", namespaces=ns))
            artifact = resolve(elem.findtext("m:artifactId", namespaces=ns))
            version = resolve(elem.findtext("m:version", namespaces=ns))
            if group and artifact:
                result.add(
                    self._dependency(f"{group}:{artifact}", version, "Maven", rel, direct=True)
                )

    def _parse_sbom(self, path: Path, rel: str, result: ScanResult) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        key_by_ref: dict[str, str] = {}
        if "bomFormat" in data and data.get("bomFormat") == "CycloneDX":
            for comp in data.get("components") or []:
                purl = comp.get("purl")
                name, version, ecosystem = comp.get("name"), comp.get("version"), None
                if purl:
                    name, version, ecosystem = self._parse_purl(purl, name, version)
                if not name:
                    continue
                dep = self._dependency(name, version, ecosystem or "Unknown", rel, direct=False)
                result.add(dep)
                if comp.get("bom-ref"):
                    key_by_ref[comp["bom-ref"]] = dep.key
            for entry in data.get("dependencies") or []:
                parent = key_by_ref.get(entry.get("ref", ""))
                for child_ref in entry.get("dependsOn") or []:
                    child = key_by_ref.get(child_ref)
                    if parent and child:
                        result.add_edge(parent, child)
        elif "spdxVersion" in data:
            for pkg in data.get("packages") or []:
                name, version, ecosystem = pkg.get("name"), pkg.get("versionInfo"), None
                for ref in pkg.get("externalRefs") or []:
                    if ref.get("referenceType") == "purl":
                        name, version, ecosystem = self._parse_purl(ref.get("referenceLocator", ""), name, version)
                if not name or name in {"Document", "SPDXRef-DOCUMENT"}:
                    continue
                dep = self._dependency(name, version, ecosystem or "Unknown", rel, direct=False)
                result.add(dep)
                if pkg.get("SPDXID"):
                    key_by_ref[pkg["SPDXID"]] = dep.key
            for rel_entry in data.get("relationships") or []:
                parent = key_by_ref.get(rel_entry.get("spdxElementId", ""))
                child = key_by_ref.get(rel_entry.get("relatedSpdxElement", ""))
                if parent and child:
                    result.add_edge(parent, child)

    @staticmethod
    def _parse_purl(purl: str, fallback_name: str | None, fallback_version: str | None) -> tuple[str, str | None, str | None]:
        match = PURL.match(purl.strip())
        if not match:
            return fallback_name or purl, fallback_version, None
        purl_type = match.group("type").lower()
        namespace = match.group("namespace") or ""
        name = unquote(match.group("namespace") or "") + unquote(match.group("name"))
        ecosystem = PURL_TO_ECOSYSTEM.get(purl_type, purl_type)
        if ecosystem.lower() == "maven" and namespace:
            name = f"{unquote(namespace.rstrip('/'))}:{unquote(match.group('name'))}"
        version = unquote(match.group("version")) if match.group("version") else fallback_version
        return name, version, ecosystem


def scan_project(path: str | Path, config: DepShieldConfig | None = None) -> ScanResult:
    """Convenience wrapper around :class:`DependencyScanner`."""
    return DependencyScanner(path, config).scan()
