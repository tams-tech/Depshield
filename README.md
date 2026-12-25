# DepShield

**Software Dependency Risk & Vulnerability Analyzer** — scan project manifests and SBOMs, match resolved versions against known CVEs via the OSV API (or bundled offline fixtures), compute context-aware risk scores, and export reports and dependency graphs.

Built with Python, REST APIs (OSV), CVSS v3.1, CycloneDX/SPDX SBOMs, NetworkX, and Streamlit.

---

## Features

| # | Feature | Implementation |
| --- | --- | --- |
| 1 | Dependency scanning | 8 manifest/lockfile formats + CycloneDX & SPDX SBOMs → one normalized dependency graph with direct/transitive relationships and PURLs |
| 2 | Known vulnerability identification | OSV REST API (`POST https://api.osv.dev/v1/query`) with on-disk cache and bundled OSV-shaped offline fixtures |
| 3 | Severity & affected packages | CVSS v3.1 base-score computation from vectors, CVE alias resolution, OSV `ECOSYSTEM`/`SEMVER` range + explicit-version evaluation |
| 4 | Risk reports | Context-aware risk score (CVSS + direct exposure + blast radius + fix availability), CVE deduplication, text/Markdown/HTML/CSV/JSON exports |
| 5 | Dependency relationship visualization | Layered SVG graph with vulnerable nodes highlighted by severity, plus Mermaid flowchart export; CycloneDX 1.5 SBOM generation |

Offline-first demos and air-gapped runs work with `--offline`; live mode automatically falls back to bundled fixtures if the OSV API is unreachable.

---

## Architecture

```mermaid
flowchart LR
    P[Project directory] --> S[scanner.py<br/>requirements / pyproject / Pipfile.lock / poetry.lock<br/>package.json / package-lock.json / pom.xml / SBOMs]
    S --> M[models.py<br/>Dependency, ScanResult, edges, PURLs]
    M --> O[osv.py<br/>OSV REST API + cache + offline fixtures]
    O --> V[versions.py + cvss.py<br/>range evaluation + CVSS v3.1]
    V --> R[risk.py<br/>RiskAnalyzer + NetworkX blast radius]
    R --> G[risk.py<br/>SVG / Mermaid dependency graph]
    R --> B[sbom.py<br/>CycloneDX 1.5 SBOM]
    R --> RP[report.py<br/>JSON / Markdown / HTML / CSV / text]
    RP --> UI[CLI / Streamlit dashboard]
    G --> UI
    B --> UI
```

Data flow: `project files → ScanResult (normalized graph) → OSV vulnerability lookups → version range filtering → deduplicated, scored findings → reports / SBOM / visualization`.

---

## Folder structure

```text
DepShield/
├── README.md
├── requirements.txt
├── .env.example
├── data/
│   ├── vulnerability_fixtures.json       # 20 OSV-shaped CVE records with CVSS v3.1 vectors
│   └── sample_projects/
│       ├── vulnerable_app/               # requirements.txt, pyproject.toml, Pipfile.lock,
│       │                                 # package.json, package-lock.json, pom.xml, bom.cdx.json
│       └── clean_app/                    # patched equivalents
├── depshield/
│   ├── __init__.py
│   ├── config.py                         # DepShieldConfig, paths, cache, skip dirs
│   ├── models.py                         # Dependency, ScanResult, Vulnerability, RiskReport, PURLs
│   ├── versions.py                       # PEP 440 / semver comparison, OSV ranges, fix selection
│   ├── cvss.py                           # CVSS v3.0/3.1 base score + severity band
│   ├── scanner.py                        # Multi-format manifest & SBOM scanner
│   ├── osv.py                            # OSVClient, OfflineVulnerabilityDB, record parsing
│   ├── risk.py                           # RiskAnalyzer, blast radius, SVG/Mermaid graph
│   ├── sbom.py                           # CycloneDX 1.5 SBOM generator
│   ├── report.py                         # text/Markdown/HTML/CSV/JSON renderers
│   ├── cli.py                            # argparse CLI
│   └── dashboard.py                      # Streamlit app
├── tests/
│   ├── conftest.py
│   ├── test_versions.py
│   ├── test_cvss.py
│   ├── test_scanner.py
│   ├── test_osv.py
│   ├── test_risk.py
│   └── test_sbom_report.py
└── docs/
    ├── MODULES.md
    └── RESUME_AND_INTERVIEW.md
```

---

## Installation

Requires Python 3.10+ (uses `tomllib`; verified on Python 3.14).

```powershell
cd DepShield
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

No API key or database is required. Live OSV lookups use the public REST endpoint; `--offline` uses the bundled fixtures exclusively.

---

## Usage

### CLI

```powershell
# Offline demo across both bundled projects
python -m depshield.cli demo --offline

# Scan a project (defaults to live OSV API with automatic offline fallback)
python -m depshield.cli scan data/sample_projects/vulnerable_app --offline
python -m depshield.cli scan . --format json --output report.json
python -m depshield.cli scan . --format mermaid

# Generate a risk report (json | markdown | html | csv)
python -m depshield.cli report data/sample_projects/vulnerable_app --offline --format html --output report.html

# Generate a CycloneDX 1.5 SBOM with vulnerability annotations
python -m depshield.cli sbom data/sample_projects/vulnerable_app --offline --output bom.cdx.json

# List bundled samples
python -m depshield.cli samples
```

### Streamlit dashboard

```powershell
streamlit run depshield/dashboard.py
```

Select a bundled sample or enter a custom path, toggle offline mode, filter by severity, and explore four tabs: **Vulnerability Findings**, **Dependency Graph**, **Dependency Inventory**, and **Reports & SBOM** (downloadable CycloneDX JSON, Markdown, HTML, CSV, and full JSON).

---

## Sample output

```text
=== clean_app (offline) ===
  14 dependencies | 0 vulnerable | 0 findings | risk 0.0/100 (MINIMAL)

=== vulnerable_app (offline) ===
  22 dependencies | 19 vulnerable | 20 findings | risk 100.0/100 (CRITICAL)
    [CRITICAL] org.apache.logging.log4j:log4j-core@2.14.1 CVE-2021-44228   risk 100.0 -> fix 2.15.0
    [CRITICAL] minimist@1.2.5                         CVE-2021-44906   risk 100.0 -> fix 1.2.6
    [CRITICAL] dot-prop@5.1.0                         CVE-2021-27292   risk 100.0 -> fix 5.2.0
    [CRITICAL] org.apache.commons:commons-text@1.9    CVE-2022-42889   risk 100.0 -> fix 1.10.0
    [CRITICAL] pillow@10.0.0                          CVE-2024-28219   risk  98.0 -> fix 10.3.0
```

Live mode queries real OSV advisories (including newer 2026 CVEs), so numbers vary over time; offline mode is deterministic for CI and demos.

---

## Risk scoring model

Each finding's score blends intrinsic severity with project-specific exposure:

```text
risk = min(100, 10 × CVSS + 6 × is_direct + min(15, 3 × blast_radius) + 5 × no_known_fix)
```

- `blast_radius` = number of transitive dependents plus 1 if direct, computed with NetworkX on the dependency graph.
- Findings are deduplicated per `(dependency, canonical CVE)` so GHSA and PYSEC aliases of the same CVE are counted once.
- Overall project risk = `min(100, 0.6 × max_package_risk + 0.4 × mean(top_5_risks) + min(10, findings))`, mapped to MINIMAL / LOW / MEDIUM / HIGH / CRITICAL.

---

## Supported inputs

| Ecosystem | Files |
| --- | --- |
| Python (PyPI) | `requirements.txt` (including `-r` includes), `pyproject.toml` (PEP 621 + Poetry), `Pipfile.lock`, `poetry.lock` |
| JavaScript (npm) | `package.json`, `package-lock.json` (v1–v3, including transitive edges) |
| Java (Maven) | `pom.xml` (with `<properties>` version resolution) |
| SBOMs | CycloneDX 1.x and SPDX 2.x JSON, with PURL parsing and dependency edges |

---

## Testing

```powershell
python -m pytest -q
```

24 tests cover PEP 440/semver version comparison, OSV range events (`introduced`, `fixed`, `last_affected`, explicit versions), CVSS v3.1 scoring, all parser formats including SPDX SBOMs, offline lookup and network-failure fallback, CVE deduplication, blast radius, graph rendering, CycloneDX generation, all report formats, and a Streamlit dashboard smoke test.

## Roadmap coverage

| Phase | Delivered |
| --- | --- |
| 1 — Environment and API setup | `config.py`, `requirements.txt`, `.env.example`, OSV fixtures |
| 2 — Dependency scanner | `scanner.py`, `models.py` (8 formats + SBOMs, normalized graph, PURLs) |
| 3 — Analysis engine | `osv.py`, `versions.py`, `cvss.py` (live/offline lookup, range matching, CVSS) |
| 4 — Risk analysis & visualization | `risk.py`, `sbom.py`, `report.py` (scoring, blast radius, SVG/Mermaid, exports) |
| 5 — Dashboard | `dashboard.py` + `cli.py` |
| 6 — Testing and documentation | `tests/`, `docs/MODULES.md`, `docs/RESUME_AND_INTERVIEW.md`, this README |

See [docs/MODULES.md](docs/MODULES.md) for the module-by-module guide and [docs/RESUME_AND_INTERVIEW.md](docs/RESUME_AND_INTERVIEW.md) for resume bullets and interview Q&A.
