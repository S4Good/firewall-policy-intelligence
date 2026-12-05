# Changelog

All notable changes to **Firewall Policy Intelligence (FPI)** are documented in this file.

## [Unreleased] - 2026-12-05

Execution-provenance reporting fix and fresh local multi-engine re-execution (v0.1.1 preparation):

- Add explicit `execution_provenance` metadata (`fresh_engine_execution`,
  `offline_report_refresh`, and conservative `unspecified` fallback) shared across JSON,
  Markdown, and HTML reports via `fpi.reporting.provenance`.
- Separate dataset assessment date (`2026-12-04`), actual UTC engine execution timestamp,
  and report generation timestamp across `assessment.json`, `benchmark.json`,
  `assessment.md`, `assessment.html`, and `reports/executive/nexora-firewall-assessment.html`.
- Display `"Batfish execution: completed"` for verified fresh Batfish executions, retain
  `"Saved Batfish run: completed"` and `"Recomputed from saved evidence; this is not a new
  Batfish scan."` for offline regenerations (`scripts/refresh_saved_reports.py`), and never
  claim a fresh execution when provenance metadata is missing or Batfish is unavailable.
- Add `--executive-html-output` to `scripts/assess.py` and include `execution_provenance`
  and `timing_interpretation` in `reports/reference/benchmark.json`.
- Add execution-provenance regression tests (`tests/test_execution_provenance.py`) covering
  fresh execution, offline refresh, legacy revision metadata, contradictory flags, missing
  metadata, and unavailable Batfish backends.
- Re-execute the full reference benchmark and enterprise assessment locally with Batfish
  `2026.08.27.3685`, Mangle `v0.7.0`, DuckDB `2.0.1`, OPI `0.1.0`, and FPI governance
  checks against the unchanged synthetic dataset; verified identical category counts,
  statuses, P10 rule attribution (`ENT-R016`/`ENT-R017` subjects, `ENT-R001`/`ENT-R017`
  effective matches), and benchmark scores (`10/12` strict, `12/12` detection-only, `0/12`
  negative-control collisions), then regenerated all official reports.
- **Dashboard visual-quality & usability review (`dashboard/app.py`, `dashboard/theme.py`,
  `.streamlit/config.toml`, `src/fpi/visualization/dashboard_data.py`):**
  - Fixed critical Material Symbols icon rendering bug (`keyboard_double_arrow` /
    `arrow_right` literal text) by removing global `!important` font overrides on `span`
    and icon containers; switched UI prose to readable system sans-serif while retaining
    monospace for technical identifiers, CIDRs, metrics, and code blocks; eliminated
    sidebar horizontal overflow (`scrollWidth == clientWidth`).
  - Wired shared `resolve_execution_provenance()` into all six dashboard pages to display
    stored-report mode, dataset assessment date, execution timestamp, and report generation
    timestamp while stating that viewing the dashboard never executes engines.
  - Refactored **Overview** (separated rule/policy vs governance metrics, executive
    summary, compact P01–P12 coverage indicator replacing identical flat bars), **Rules**
    (separated technical vs governance status, human-readable categories, P10
    `policy_subject`/`effective_match` evidence roles), **Findings** (domain segmented
    control, priority ordering, engine-specific evidence labels replacing misleading
    `Proof: no`, description/impact/review/verification cards with collapsed raw evidence,
    no uncalibrated decimal confidence probabilities), **Network** (larger readable
    topology diagram, separate modeled P09 boundary violation callout with `EXITS_NETWORK`
    non-delivery caveat), **Processes** (readable business variant descriptions, unapproved
    implementation and bottleneck highlights, clearer OPI DFG), and **Methodology**
    (preserved `10/12`, `12/12`, `2` disagreements, `0` collisions, and benchmark
    provenance).
  - Added dashboard visual/semantic regression tests (`tests/test_dashboard_review.py`)
    and verified all six pages in headless Chrome (`1440×1200`, 100% zoom).

Earlier 2026-12-05 reporting and evidence corrections:

- Resolve P10 matched rule IDs against scoped snapshot lines and operational inventory;
  retain separate policy-linked subjects and effective matches.
- Separate rule/policy findings from governance records; explain non-additive firewall
  associations and the synthetic overdue-review population.
- Add one-row-per-rule CSV/HTML register with categories, statuses and evidence roles.
- Publish strict status classification alongside detection-only benchmark metrics and
  annotated negative-control results; preserve status disagreements and fixture truth.
- Replace ambiguous Batfish coverage badges; show collective category coverage and
  engine status separately. Clarify P07/P09/P10 supplementary policy assumptions.
- Clarify historical P08 usage, modeled-boundary P09 forwarding, runtime overhead and
  fictional-scenario priorities. Refresh stale architecture/limitations documentation.
- Add regression tests for scoped rule attribution, aggregation units, strict benchmark
  semantics, archived outcomes and reporting consistency.

## [0.1.0] - 2026-12-04

Initial v0.1.0 proof-of-concept freeze covering all 12 firewall problem categories (`P01`–`P12`)
on the independent synthetic Nexora GmbH dataset.

### Added

- **Core Assessment Pipeline:** Operational ingestion, strict IPv4 schema validation,
  normalization, unified finding aggregation, and ground-truth-isolated benchmarking
  (`fpi.benchmarking.compare` is the sole ground-truth reader).
- **Genuine Batfish Integration (`pybatfish` + Batfish `2026.08.27.3685`):**
  - Loopback-only (`127.0.0.1:9996`) session, snapshot parse/topology/routing diagnostics,
    and honest `"Not assessed — Batfish backend unavailable."` degradation when offline.
  - Genuine Batfish analyses across `P02` (`filterLineReachability` + differential
    `compareFilters`), `P03` (`filterLineReachability`), `P04` and `P05`
    (`findMatchingFilterLines` + `searchFilters` witness flows), `P07` (`searchFilters` +
    default-deny shadowing), `P09` (end-to-end `reachability` + `testFilters`), and `P10`
    (cross-firewall `testFilters`).
- **Go + Google Mangle Reasoning (`codeberg.org/TauCeti/mangle-go` `v0.7.0`):**
  - Declarative rules with extensional provenance proof trees for `P01`, `P06`
    (zero-hit `candidate` and incomplete-telemetry `unknown`), `P08` (`candidate`), `P11`,
    and approved `P07`/`P11` intentional exceptions.
- **DuckDB Telemetry Analytics (`duckdb` `2.0.1`):**
  - In-memory SQL rollups measuring daily and per-rule telemetry completeness and
    complete-window zero-hit rules without coercing missing telemetry to zero.
- **Open Process Intelligence (`open-process-intelligence` `0.1.0`) & Separate Governance Checks:**
  - Directly-follows process graph, variants, throughput metrics, and potential bottleneck
    transitions via OPI, strictly separated from deterministic `P12` governance checks.
- **Reporting Suite:**
  - Machine-readable `reports/enterprise/assessment.json`, `reports/enterprise/findings.csv`,
    and `reports/reference/benchmark.json` using portable relative paths.
  - Detailed technical assessment (`reports/enterprise/assessment.md`).
  - Concise standalone minimalist SF Mono executive HTML report
    (`reports/executive/nexora-firewall-assessment.html` and
    `reports/enterprise/assessment.html`).
- **Minimalist Streamlit Dashboard (`dashboard/app.py` + `dashboard/theme.py`):**
  - Six pages (**Overview**, **Rules**, **Findings**, **Network**, **Processes**,
    **Methodology**) using SF Mono dark styling, linear-scale Plotly charts, progressive
    disclosure, and cross-platform relative path resolution for Windows and macOS ARM64.
- **Validation & Release Hygiene:**
  - 12 Python unit/integration/dashboard tests, 2 Go Mangle unit tests, Ruff linting,
    cross-platform `.gitignore`, and audit confirming zero secrets, credentials, PII, or
    machine-specific paths.
