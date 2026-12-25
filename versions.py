"""Version comparison and OSV range evaluation.

Uses PEP 440 semantics for PyPI and dotted numeric/semver comparison for npm,
Maven, Go, and other ecosystems.
"""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

ZERO = "0"
NUMERIC_SEGMENT = re.compile(r"^(\d+)(.*)$")


def normalize_version(version: str) -> str:
    """Strip leading v prefixes and build metadata that does not affect order."""
    v = version.strip().lstrip("vV")
    return v.split("+", 1)[0]


def _semver_tuple(version: str) -> tuple:
    """Turn a dotted version into a comparable tuple of ints and strings."""
    parts = re.split(r"[.\-_]", normalize_version(version))
    result: list[tuple[int, object]] = []
    for part in parts:
        match = NUMERIC_SEGMENT.match(part)
        if match:
            result.append((0, int(match.group(1))))
            rest = match.group(2)
            if rest:
                result.append((1, rest.lower()))
        elif part:
            # Pre-release qualifiers sort before numeric release segments.
            result.append((-1, part.lower()))
    return tuple(result)


def compare_versions(a: str, b: str, ecosystem: str = "PyPI") -> int | None:
    """Return -1/0/1 for a vs b, or None when comparison is not possible."""
    if a == ZERO and b == ZERO:
        return 0
    if a == ZERO:
        return -1
    if b == ZERO:
        return 1
    try:
        va, vb = Version(normalize_version(a)), Version(normalize_version(b))
        return (va > vb) - (va < vb)
    except InvalidVersion:
        pass
    try:
        ta, tb = _semver_tuple(a), _semver_tuple(b)
        return (ta > tb) - (ta < tb)
    except (TypeError, ValueError):
        return None


def normalize_ecosystem(ecosystem: str) -> str:
    return "pypi" if ecosystem.strip().lower() == "pypi" else ecosystem.strip().lower()


def version_in_range(version: str | None, range_obj: dict, ecosystem: str) -> bool:
    """Evaluate one OSV ``affected[].ranges[]`` entry against a version.

    Supports ``ECOSYSTEM`` and ``SEMVER`` ranges with ``introduced``, ``fixed``,
    ``last_affected``, and ``limit`` events following OSV event ordering.
    """
    if not version:
        return False
    if range_obj.get("type") in {"GIT", "GITHUB"}:
        return False
    events = range_obj.get("events") or []
    affected = False
    for event in events:
        if "introduced" in event:
            boundary = str(event["introduced"])
            if boundary == ZERO:
                affected = True
            else:
                cmp = compare_versions(version, boundary, ecosystem)
                if cmp is not None and cmp >= 0:
                    affected = True
        elif "fixed" in event:
            cmp = compare_versions(version, str(event["fixed"]), ecosystem)
            if cmp is not None and cmp >= 0:
                affected = False
        elif "last_affected" in event:
            cmp = compare_versions(version, str(event["last_affected"]), ecosystem)
            if cmp is not None and cmp > 0:
                affected = False
        elif "limit" in event:
            cmp = compare_versions(version, str(event["limit"]), ecosystem)
            if cmp is not None and cmp >= 0:
                affected = False
    return affected


def is_version_affected(version: str | None, vulnerability: dict, ecosystem: str) -> bool:
    """Check explicit ``affected[].versions`` and ``affected[].ranges``."""
    if not version:
        return False
    affected_entries = vulnerability.get("affected") or []
    if not affected_entries:
        # Flat fixture format without an affected wrapper.
        explicit = vulnerability.get("affected_versions") or []
        if version in explicit:
            return True
        return any(version_in_range(version, r, ecosystem) for r in vulnerability.get("ranges") or [])
    for entry in affected_entries:
        if version in (entry.get("versions") or []):
            return True
        if any(version_in_range(version, r, ecosystem) for r in entry.get("ranges") or []):
            return True
    return False


def extract_fixed_versions(vulnerability: dict) -> list[str]:
    """Collect all fixed versions from OSV affected ranges."""
    fixed: list[str] = []
    entries = vulnerability.get("affected") or [vulnerability]
    for entry in entries:
        for range_obj in entry.get("ranges") or []:
            for event in range_obj.get("events") or []:
                if "fixed" in event:
                    value = str(event["fixed"])
                    if value not in fixed:
                        fixed.append(value)
    return fixed


def find_smallest_fix(version: str, fixed_versions: list[str], ecosystem: str) -> str | None:
    """Choose the first fixed version greater than the installed version."""
    candidates = [
        v
        for v in fixed_versions
        if v != ZERO and (compare_versions(v, version, ecosystem) or 0) > 0
    ]
    if not candidates:
        return None
    def sort_key(item: str):
        try:
            return (0, Version(normalize_version(item)))
        except InvalidVersion:
            return (1, _semver_tuple(item))

    candidates.sort(key=sort_key)
    return candidates[0]
