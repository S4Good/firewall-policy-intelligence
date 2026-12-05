# Firewall Policy Intelligence (`v0.1.1`)

**Firewall Policy Intelligence (FPI)** is a read-only, evidence-based firewall policy assessment
and governance proof of concept. It evaluates all **12 firewall problem categories (`P01`–`P12`)**
by combining genuine **Batfish** packet-space and reachability verification, **Go + Google Mangle**
declarative reasoning with derivation proofs, **DuckDB** SQL telemetry analytics, **Open Process
Intelligence (OPI)** process mining, and separate deterministic governance checks.

FPI consumes operational datasets from the independent sibling repository
[`synthetic-firewall-enterprise`](../synthetic-firewall-enterprise) (**Nexora GmbH**, a fictional
enterprise). Detection engines never access ground-truth files.

> **Executive HTML Report:** Open [reports/executive/nexora-firewall-assessment.html](reports/executive/nexora-firewall-assessment.html)
> (also available at [reports/enterprise/assessment.html](reports/enterprise/assessment.html)) directly
> in any local browser — standalone, zero external dependencies.
> Detailed technical report: [reports/enterprise/assessment.md](reports/enterprise/assessment.md) |
> Machine-readable outputs: [reports/enterprise/assessment.json](reports/enterprise/assessment.json),
> [reports/enterprise/findings.csv](reports/enterprise/findings.csv),
> [reports/reference/benchmark.json](reports/reference/benchmark.json).

---

## Architecture

```text
../synthetic-firewall-enterprise (external operational dataset + Cisco IOS snapshots)
        │
        ▼
Python Ingestion ─► Strict Schema Validation ─► Normalization
        │
        ├──► Batfish / Pybatfish (127.0.0.1:9996)   P02, P03, P04, P05, P07, P09, P10
        ├──► Go + Mangle (mangle-go v0.7.0)         P01, P06, P08, P11 + approved exceptions
        ├──► DuckDB (v2.0.1 SQL telemetry rollup)   Usage completeness & zero-hit windows
        ├──► Open Process Intelligence (v0.1.0)     DFG, variants, throughput, bottlenecks
        └──► FPI Custom Governance Checks           P12 (separate from OPI)
                        │
                        ▼
             Unified Finding Aggregation
               │                    │
     Reports & Dashboard     Optional Benchmarking
   (JSON/CSV/MD/HTML/UI)   (ground truth loaded ONLY here)
```

---

## Pinned Dependencies & Container Digest

| Component | Version / Digest |
|---|---|
| Python | `>=3.12, <3.13` (validated on `3.12.10`) |
| Go | `>=1.25.0` (validated on `1.27.4`) |
| Mangle (`codeberg.org/TauCeti/mangle-go`) | `v0.7.0` (pinned in `reasoning/mangle/go.mod`) |
| Batfish Container Image | `batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c` |
| Batfish Service Version | `2026.08.27.3685` (`api_version: 0.0.0`) |
| Pybatfish | `2026.9.17.3748` |
| DuckDB | `2.0.1` |
| Open Process Intelligence | `0.1.0` |
| Pandas / PyArrow / PyYAML | `3.1.2` / `26.0.1` / `6.0.4` |
| Plotly / Streamlit | `7.2.0` / `1.68.0` |
| Test / Lint (`pytest`, `ruff`) | `9.2.0` / `0.17.6` |

Full transitive Python lockfile: [requirements.lock.txt](requirements.lock.txt).

---

## Installation

Clone both sibling repositories into the same parent workspace directory:

```text
workspace/
├── synthetic-firewall-enterprise/
└── firewall-policy-intelligence/
```

### Windows (PowerShell)

1. Install **Python 3.12**, **Go 1.25+**, and **Rancher Desktop** (or Docker Desktop).
2. Create and activate the virtual environment:
   ```powershell
   cd firewall-policy-intelligence
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\python.exe -m pip install -r requirements.lock.txt
   ```
3. Start the pinned local Batfish container (bound strictly to loopback `127.0.0.1:9996`):
   ```powershell
   docker run -d --name batfish -p 127.0.0.1:9996:9996 `
     batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c
   ```

### macOS ARM64 (Apple Silicon)

1. Install **Python 3.12**, **Go 1.25+**, and a container runtime (**OrbStack**, **Rancher Desktop**, or **Docker Desktop** with Rosetta 2 enabled for `linux/amd64` containers):
   ```bash
   brew install python@3.12 go
   ```
2. Create the virtual environment and install pinned dependencies:
   ```bash
   cd firewall-policy-intelligence
   python3.12 -m venv .venv
   .venv/bin/python -m pip install --upgrade pip
   .venv/bin/python -m pip install -r requirements.lock.txt
   ```
   *(If a pinned wheel in `requirements.lock.txt` is platform-specific, install via `.venv/bin/python -m pip install -e ".[test]"`.)*
3. Start the pinned local Batfish container on loopback (`--platform linux/amd64` ensures compatibility on Apple Silicon):
   ```bash
   docker run -d --name batfish --platform linux/amd64 -p 127.0.0.1:9996:9996 \
     batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c
   ```

---

## Reproducing the Assessment

All commands run from the `firewall-policy-intelligence` repository root using relative sibling paths.

### 1. Run Independent 12-Category Reference Benchmark

Windows (PowerShell):

```powershell
.\.venv\Scripts\python.exe scripts\assess.py `
  --dataset-dir ..\synthetic-firewall-enterprise\data\synthetic\reference `
  --batfish-snapshot ..\synthetic-firewall-enterprise\snapshots\synthetic\reference `
  --batfish-network fpi-reference `
  --batfish-snapshot-name reference `
  --benchmark `
  --benchmark-output reports\reference\benchmark.json
```

macOS / Linux:

```bash
.venv/bin/python scripts/assess.py \
  --dataset-dir ../synthetic-firewall-enterprise/data/synthetic/reference \
  --batfish-snapshot ../synthetic-firewall-enterprise/snapshots/synthetic/reference \
  --batfish-network fpi-reference \
  --batfish-snapshot-name reference \
  --benchmark \
  --benchmark-output reports/reference/benchmark.json
```

### 2. Run Full 12-Category Enterprise Assessment

Windows (PowerShell):

```powershell
.\.venv\Scripts\python.exe scripts\assess.py `
  --dataset-dir ..\synthetic-firewall-enterprise\data\synthetic\enterprise `
  --batfish-snapshot ..\synthetic-firewall-enterprise\snapshots\synthetic\enterprise `
  --batfish-network fpi-enterprise `
  --batfish-snapshot-name enterprise `
  --output reports\enterprise\assessment.json `
  --csv-output reports\enterprise\findings.csv `
  --md-output reports\enterprise\assessment.md `
  --html-output reports\enterprise\assessment.html `
  --reference-benchmark-json reports\reference\benchmark.json
```

macOS / Linux:

```bash
.venv/bin/python scripts/assess.py \
  --dataset-dir ../synthetic-firewall-enterprise/data/synthetic/enterprise \
  --batfish-snapshot ../synthetic-firewall-enterprise/snapshots/synthetic/enterprise \
  --batfish-network fpi-enterprise \
  --batfish-snapshot-name enterprise \
  --output reports/enterprise/assessment.json \
  --csv-output reports/enterprise/findings.csv \
  --md-output reports/enterprise/assessment.md \
  --html-output reports/enterprise/assessment.html \
  --reference-benchmark-json reports/reference/benchmark.json
```

### 3. Launch the Minimalist Streamlit Dashboard

Windows:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

macOS / Linux:

```bash
.venv/bin/python -m streamlit run dashboard/app.py
```

Dashboard pages: **Overview**, **Rules**, **Findings**, **Network**, **Processes**, and **Methodology**. Override paths via `FPI_ENTERPRISE_REPORT`, `FPI_REFERENCE_BENCHMARK`, or `FPI_DATASET_DIR` if repositories are not placed side by side.

### 4. Validate and Run Tests

Windows (PowerShell):

```powershell
$env:FPI_TEST_DATASET_DIR = '..\synthetic-firewall-enterprise\data\synthetic\reference'
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check .
Set-Location reasoning\mangle; go test -v -count=1 ./...
```

macOS / Linux:

```bash
FPI_TEST_DATASET_DIR=../synthetic-firewall-enterprise/data/synthetic/reference .venv/bin/python -m pytest -v
.venv/bin/python -m ruff check .
(cd reasoning/mangle && go test -v -count=1 ./...)
```

---

## Assessment results and reporting correction (2026-12-05)

**Synthetic demonstration:** Nexora GmbH is fictional. Priorities describe modeled
scenarios, not security findings about a real organization. The assessment date remains
**2026-12-04**. This reporting correction uses the archived engine evidence; it does not
claim a new Batfish, Mangle or OPI run.

### Enterprise Assessment (`data/synthetic/enterprise` — Nexora GmbH, fictional)

- **Coverage:** `12 / 12` problem categories evaluated across `5` Cisco IOS firewalls, `800` rules, `8` zones, `25` applications, `150` assets, `292,000` daily usage records, and `500` change requests (`2,037` events).
- **Batfish validation:** `5/5` configs `PASSED`, `0` init issues, `0` parse warnings, `0` conversion warnings, `28` interfaces, `10` Layer 3 edges, `141` OSPF/connected routes.
- **Rule/policy assessment (P01–P11):** `85` records referencing `75` distinct subject rules:
  `11` confirmed, `43` candidate, `29` unknown telemetry and `2` approved exceptions.
- **Governance assessment (P12):** `975` confirmed records referencing `799` distinct rules.
  These records describe reviews, approvals and metadata; they are not 975 packet-filter defects.
- **All records:** `1,060` distinct records. The legacy `986` confirmed count combines
  `11` rule/policy findings with `975` governance findings. A rule can appear in several
  categories. The [unique-rule register](reports/enterprise/rule_summary.csv) lists each
  referenced rule once, with its categories, statuses and evidence roles.
- **Firewall associations:** `1,061` because the single P10 finding involves both FW-01
  and FW-02. Per-firewall counts are non-additive; this does not add a finding.
- **Why 799 rules?** The generator assigns `2026-06-01` as the last review date for `798`
  rules (186 days before assessment, beyond the 180-day threshold), plus one older
  review. The high governance count is a property of the constructed data.

Saved component outputs:

- Batfish (`17`): `P02` (`5` candidates, differential `compareFilters` verified `0` differing flows), `P03` (`5` confirmed), `P04` (`2` candidates), `P05` (`2` confirmed), `P07` (`1` candidate shadowing explicit default deny), `P09` (`1` confirmed: `GUEST → DATABASE` TCP/5432), `P10` (`1` confirmed: `POL-CUSTOMER-API` `FW-01 PERMIT` vs `FW-02 DENY`).
- Mangle (`68`): `P01` (`1` confirmed), `P06` (`4` candidates + `29` unknowns), `P07` (`1` approved exception), `P08` (`31` retired-app candidates with `107,110` historical observed hits), `P11` (`1` expired confirmed + `1` approved in-date exception).
- DuckDB telemetry: `99.68%` record completeness (`291,075 / 292,000`), `771 / 800` full-window rules.
- OPI process mining: `3` variants (`64.2%` standard, `25.0%` unapproved bypass, `10.8%` rework), mean throughput `13.88 d`, median `4.00 d`, P90 `33.60 d`.
- Custom governance checks (`975` `P12` confirmed): `799` stale reviews (>180 d), `125` unapproved implementations, `50` overdue review SLAs (>30 d), `1` missing owner/justification.

P10 now distinguishes the policy-linked rule **ENT-R016** from the effective match
**ENT-R001** at FW-01-IN sequence 10. FW-02 matches **ENT-R017** at sequence 170.
Remediation must consider both intended policy and effective rule ordering.

Batfish contributes to seven categories; all twelve are evaluated collectively by
Batfish, Mangle, DuckDB and the Python orchestration/policy checks. OPI supplies process
analytics; P12 findings come from separately labeled deterministic governance checks.
See [supplementary policy checks](docs/policy-context-checks.md) for precise guarantees:
P07 is a broad-scope heuristic, P09 is a modeled trust-baseline result ending in
`EXITS_NETWORK`, and P10 tests selected shared-policy packet witnesses.

Historical P08 hits do not establish post-retirement use: the available application
inventory has no retirement effective date. Verify mapping and current dependencies
before considering a rule change; finding severity and change risk are separate.

### Reference benchmark (`data/synthetic/reference`, 50 rules; annotated controls only)

- **Strict confirmed matches:** `7 / 9` (`P01`, `P03`, `P05`, `P09`, `P10`, `P11`, `P12`)
- **Status disagreements:** `2 / 9` expected confirmed cases (`P06` `REF-R011`, `P08`
  `REF-R014`) are emitted as candidates. These are strict classification misses.
  Observation confidence is separate from permission to remove a rule; statuses were
  preserved and ground truth was not changed to improve the score.
- **Candidate exact matches:** `3 / 3` (`P02`, `P04`, `P07`).
- **Exact positive classification:** `10 / 12` (same category, full subject-rule set and status).
- **Detection only:** `12 / 12` (same category and rule set, confirmed/candidate interchangeable).
- **Negative-control collisions:** `0 / 12` annotated negative controls. This is not a
  global false-positive estimate. Unlabelled findings are not assumed correct or incorrect.
- **Separate controls:** unknown `1 / 1`; approved exceptions `2 / 2`.

Definitions and strict/detection-only category metrics are in
[benchmarking](docs/benchmarking.md). The small selected fixture does not establish
production accuracy or accuracy across every one of its 50 rules.

### Rebuild the corrected presentation from saved evidence

From the FPI directory in PowerShell, with the sibling dataset present:

```powershell
.\.venv\Scripts\python.exe scripts\refresh_saved_reports.py `
  --dataset-dir ..\synthetic-firewall-enterprise\data\synthetic\enterprise `
  --snapshot-dir ..\synthetic-firewall-enterprise\snapshots\synthetic\enterprise `
  --revision-date 2026-12-05
Start-Process .\reports\executive\nexora-firewall-assessment.html
```

This command rechecks line attribution, recomputes aggregation and benchmark metrics,
and renders saved results. Its provenance records file hashes and `new_engine_execution=false`.
Use `scripts/assess.py` for a fresh assessment with the real engines. Add
`--rule-summary-output reports/enterprise/rule_summary.csv` to export the per-rule register.
The [critique resolution](docs/review-resolution.md) records each correction and its basis.

---

## Limitations

- **Fictional synthetic data only:** Nexora GmbH is synthetic; reference fixture controls verify engine semantics and do **not** represent production accuracy. No accuracy claim is made for unlabeled enterprise rules.
- **Stateless IPv4 model boundaries:** Stateful inspection, return traffic, IPv6, NAT, object/service groups, and dynamic time-based ACL expiry are outside the IOS ACL model.
- **Read-only assessment:** FPI never contacts production networks or modifies firewall rules; zero observed traffic never proves safe removal without human verification.
- **Offline degradation:** When the local Batfish service (`127.0.0.1:9996`) is unavailable, Batfish-dependent categories report `"Not assessed — Batfish backend unavailable."` and never substitute Python approximations.
