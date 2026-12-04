# Firewall Policy Intelligence

Firewall Policy Intelligence (FPI) is an independent, read-only, evidence-based firewall policy
assessment and governance solution. It consumes an external dataset directory; the fictional
enterprise data generator (**Nexora GmbH**) is maintained separately in
`synthetic-firewall-enterprise`.

The assessment pipeline is separated into ingestion, schema validation, normalization, engine
adapters, logical reasoning (`mangle-go`), process intelligence (`open-process-intelligence`),
custom governance checks, finding aggregation, benchmarking, visualization, reporting, and an
interactive Streamlit dashboard. Detection adapters receive operational inputs only. Ground truth
is loaded exclusively by the optional benchmark module (`fpi.benchmarking.compare`).

## Reproduce Reference Benchmark and Enterprise Assessment

Run from the repository root (`c:\Users\shkh\Projects\firewall-policy-intelligence`) using the
project virtual environment:

### 1. Regenerate Synthetic Datasets and Batfish-Ready Cisco IOS Snapshots (Optional)

```powershell
.\.venv\Scripts\python.exe C:\Users\shkh\Projects\synthetic-firewall-enterprise\scripts\generate_data.py
```

### 2. Generate Full 12-Category Reference Benchmark (`reports/reference/benchmark.json`)

```powershell
.\.venv\Scripts\python.exe scripts\assess.py `
  --dataset-dir C:\Users\shkh\Projects\synthetic-firewall-enterprise\data\synthetic\reference `
  --batfish-snapshot C:\Users\shkh\Projects\synthetic-firewall-enterprise\snapshots\synthetic\reference `
  --batfish-network fpi-reference `
  --batfish-snapshot-name reference `
  --benchmark `
  --benchmark-output reports\reference\benchmark.json
```

### 3. Run Full 12-Category Enterprise Assessment and Export All Reports

Generates `reports/enterprise/assessment.json`, `reports/enterprise/findings.csv`,
`reports/enterprise/assessment.md` (detailed technical assessment), and standalone minimalist
`reports/enterprise/assessment.html` (concise executive report):

```powershell
.\.venv\Scripts\python.exe scripts\assess.py `
  --dataset-dir C:\Users\shkh\Projects\synthetic-firewall-enterprise\data\synthetic\enterprise `
  --batfish-snapshot C:\Users\shkh\Projects\synthetic-firewall-enterprise\snapshots\synthetic\enterprise `
  --batfish-network fpi-enterprise `
  --batfish-snapshot-name enterprise `
  --output reports\enterprise\assessment.json `
  --csv-output reports\enterprise\findings.csv `
  --md-output reports\enterprise\assessment.md `
  --html-output reports\enterprise\assessment.html `
  --reference-benchmark-json reports\reference\benchmark.json
```

You can also set `$env:FPI_DATASET_DIR` instead of passing `--dataset-dir`. Ground-truth files are
never required or accessed by detection engines.

## Launch the Interactive Dashboard

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

By default, the dashboard reads `reports/enterprise/assessment.json` and
`reports/reference/benchmark.json` (override with `FPI_ENTERPRISE_REPORT`,
`FPI_REFERENCE_BENCHMARK`, or `FPI_DATASET_DIR` if needed).

Dashboard pages:

1. **Overview** — four primary KPIs (firewalls, rules, confirmed and candidate findings),
   findings by category and assessment coverage charts, compact engine status, persistent
   `"Partial assessment · Batfish unavailable"` indicator, and expandable secondary metrics.
2. **Rules** — compact searchable rule table with firewall, category, status, and action
   filters, plus on-demand rule detail, usage telemetry, business context, and related findings.
3. **Findings** — compact finding table with progressive disclosure for reasoning, recommended
   human review, verification requirements, structured evidence, and genuine Mangle proofs.
4. **Network** — clean declared topology visualization, configured ACL policy matrix,
   Batfish snapshot readiness, and applications/assets inventory, clearly distinguished from
   verified reachability.
5. **Processes** — genuine OPI directly-follows graph, variants, and throughput metrics, with
   detailed bottleneck/lifecycle tables in expandable sections and custom governance checks
   separated into a dedicated tab.
6. **Methodology** — reference benchmark results, P06/P08 classification discrepancies,
   positive/negative controls, complete P01–P12 coverage matrix, execution timings, and known
   limitations.

## Engine Behavior and Evidence Boundaries

- **Batfish / Pybatfish (`127.0.0.1:9996`, loopback-only):** Parses complete Cisco IOS device
  snapshots (`configs/FW-01.cfg`–`FW-05.cfg`) with OSPF routing, Layer 3 interfaces, ACL
  attachments, and explicit default deny. Executes genuine Batfish questions for P02
  (`filterLineReachability` + differential `compareFilters`), P03 (`filterLineReachability`),
  P04 & P05 (`findMatchingFilterLines` + `searchFilters` witness flows), P07 (`searchFilters` +
  default-deny shadowing), P09 (end-to-end `reachability` + `testFilters`), and P10
  (cross-firewall `testFilters`). When no local Batfish service is reachable, these categories
  honestly report `"Not assessed — Batfish backend unavailable."` and never fabricate results.
- **DuckDB (`duckdb` v2.0.1):** Executes SQL analytics over normalized daily usage telemetry to
  measure record/rule completeness and complete-window zero-hit rules without coercing missing
  telemetry to zero.
- **Mangle (`codeberg.org/TauCeti/mangle-go` v0.7.0):** Evaluates declarative rules for P01
  (confirmed exact duplicates), P06 (zero-hit `candidate` and incomplete-telemetry `unknown`),
  P08 (retired-application `candidate`), P11 (confirmed expired temporary rules and in-date
  approved exceptions), and approved P07 exceptions with derivation proof trees. P06 and P08
  remain `candidate` rather than `confirmed` because zero observed hits or retired CMDB status
  alone do not prove removal safety.
- **Open Process Intelligence (`open-process-intelligence` v0.1.0):** Discovers the
  directly-follows process graph, variants, case throughput, and potential transition bottlenecks.
- **Custom Governance Checks (`fpi-custom-governance-check`):** Reported separately from OPI for
  P12 governance controls (unapproved implementations, overdue review SLAs, stale reviews, and
  missing owner/justification metadata).

## Validate and Run Tests

```powershell
# Python unit + integration tests (with external reference dataset)
$env:FPI_TEST_DATASET_DIR = 'C:\Users\shkh\Projects\synthetic-firewall-enterprise\data\synthetic\reference'
.\.venv\Scripts\python.exe -m pytest -v

# Linter
.\.venv\Scripts\python.exe -m ruff check .

# Go Mangle unit tests
Set-Location reasoning\mangle
go test -v ./...
```

## Scope and Limitations

- **Synthetic Data Only:** Nexora GmbH is a fictional enterprise maintained in the sibling
  `synthetic-firewall-enterprise` repository.
- **No Accuracy Claim for Unlabeled Enterprise Records:** Synthetic reference benchmarks verify
  known controls and do not establish production accuracy or accuracy on unlabeled enterprise rules.
- **Read-Only Assessment:** No production systems are contacted and no automatic firewall
  modifications are performed.
- **Batfish Unavailable Without Local Service:** Packet-space shadowing, redundancy, conflict,
  and routed reachability remain unassessed until a local Batfish backend is started separately.
