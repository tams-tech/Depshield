"""Configuration for DepShield."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_FIXTURES = DATA_DIR / "vulnerability_fixtures.json"
DEFAULT_CACHE_DIR = Path.home() / ".depshield" / "cache"
DEFAULT_SAMPLES_DIR = DATA_DIR / "sample_projects"
OSV_API_URL = "https://api.osv.dev/v1"


@dataclass
class DepShieldConfig:
    """Runtime settings for scanning, vulnerability lookup, and reporting."""

    offline: bool = False
    api_url: str = field(default_factory=lambda: os.getenv("DEPSHIELD_OSV_URL", OSV_API_URL))
    timeout: float = field(default_factory=lambda: float(os.getenv("DEPSHIELD_TIMEOUT", "6")))
    fixtures_path: Path = field(
        default_factory=lambda: Path(os.getenv("DEPSHIELD_FIXTURES", str(DEFAULT_FIXTURES)))
    )
    cache_dir: Path = field(
        default_factory=lambda: Path(os.getenv("DEPSHIELD_CACHE_DIR", str(DEFAULT_CACHE_DIR)))
    )
    use_cache: bool = True
    samples_dir: Path = DEFAULT_SAMPLES_DIR
    skip_dirs: tuple[str, ...] = (
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "site-packages",
    )

    @classmethod
    def from_env(cls) -> "DepShieldConfig":
        return cls(offline=os.getenv("DEPSHIELD_OFFLINE", "").lower() in {"1", "true", "yes"})
