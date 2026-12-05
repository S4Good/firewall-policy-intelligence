# Changelog

All notable changes to **Firewall Policy Intelligence (FPI)** are documented in this file.

## [Unreleased] - 2026-12-05

Reporting and evidence corrections to the archived 2026-12-04 assessment:

- Resolve P10 matched rule IDs against scoped snapshot lines and operational inventory;
  retain separate policy-linked subjects and effective matches.
- Separate rule/policy findings from governance records; explain non-additive firewall
  associations and the synthetic overdue-review population.
- Add one-row-per-rule CSV/HTML register with categories, statuses and evidence roles.
- Publish strict status classification alongside detection-only benchmark metrics and
  annotated negative-control results; preserve status disagreements and fixture truth.
- Replace ambiguous Batfish coverage badges; show collective category coverage and
  saved-run status separately. Clarify P07/P09/P10 supplementary policy assumptions.
- Clarify historical P08 usage, modeled-boundary P09 forwarding, runtime overhead and
  fictional-scenario priorities. Refresh stale architecture/limitations documentation.
- Regenerate HTML, Markdown, JSON and CSV from archived evidence with explicit offline
  revision provenance. No new Batfish/Mangle/OPI execution is claimed by this correction.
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
