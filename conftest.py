"""Shared pytest fixtures for DepShield tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from depshield.cli import assess
from depshield.config import DepShieldConfig
from depshield.models import RiskReport
from depshield.scanner import DependencyScanner


@pytest.fixture
def config() -> DepShieldConfig:
    return DepShieldConfig(offline=True)


@pytest.fixture
def samples_dir() -> Path:
    return DepShieldConfig().samples_dir


@pytest.fixture
def vulnerable_scan(samples_dir, config) -> "object":
    return DependencyScanner(samples_dir / "vulnerable_app", config).scan()


@pytest.fixture
def vulnerable_report(samples_dir, config) -> RiskReport:
    return assess(samples_dir / "vulnerable_app", config)
