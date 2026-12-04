# Firewall Policy Intelligence (`v0.1.0`)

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

## v0.1.0 Assessment Results & Benchmark Summary

### Enterprise Assessment (`data/synthetic/enterprise` — Nexora GmbH, fictional)

- **Coverage:** `12 / 12` problem categories evaluated across `5` Cisco IOS firewalls, `800` rules, `8` zones, `25` applications, `150` assets, `292,000` daily usage records, and `500` change requests (`2,037` events).
- **Batfish validation:** `5/5` configs `PASSED`, `0` init issues, `0` parse warnings, `0` conversion warnings, `28` interfaces, `10` Layer 3 edges, `141` OSPF/connected routes.
- **Findings (`1,060` records across `799` unique rules):** `986` confirmed, `43` candidate, `29` unknown telemetry, `2` intentional exceptions.
  - Batfish (`17`): `P02` (`5` candidates, differential `compareFilters` verified `0` differing flows), `P03` (`5` confirmed), `P04` (`2` candidates), `P05` (`2` confirmed), `P07` (`1` candidate shadowing explicit default deny), `P09` (`1` confirmed: `GUEST → DATABASE` TCP/5432), `P10` (`1` confirmed: `POL-CUSTOMER-API` `FW-01 PERMIT` vs `FW-02 DENY`).
  - Mangle (`68`): `P01` (`1` confirmed), `P06` (`4` candidates + `29` unknowns), `P07` (`1` approved exception), `P08` (`31` retired-app candidates — still recording `107,110` observed hits), `P11` (`1` expired confirmed + `1` approved in-date exception).
  - DuckDB telemetry: `99.68%` record completeness (`291,075 / 292,000`), `771 / 800` full-window rules.
  - OPI process mining: `3` variants (`64.2%` standard, `25.0%` unapproved bypass, `10.8%` rework), mean throughput `13.88 d`, median `4.00 d`, P90 `33.60 d`.
  - Custom governance checks (`975` `P12` confirmed): `799` stale reviews (>180 d), `125` unapproved implementations, `50` overdue review SLAs (>30 d), `1` missing owner/justification.

### Independent Reference Benchmark (`data/synthetic/reference`, 50 rules)

- **Strict confirmed matches:** `7 / 9` (`P01`, `P03`, `P05`, `P09`, `P10`, `P11`, `P12`)
- **Conservative candidate discrepancies:** `2 / 9` (`P06` `REF-R011` and `P08` `REF-R014`, intentionally retained as `candidate` because zero hits or retired CMDB status alone do not establish safe removal)
- **Candidate truth matches:** `3 / 3` (`P02`, `P04`, `P07`) | **Unknown cases matched:** `1 / 1` (`REF-R028`) | **Intentional exceptions:** `2 / 2` | **Negative control collisions (FP):** `0 / 12` | **False negatives:** `0 / 12`.

---

## Limitations

- **Fictional synthetic data only:** Nexora GmbH is synthetic; reference fixture controls verify engine semantics and do **not** represent production accuracy. No accuracy claim is made for unlabeled enterprise rules.
- **Stateless IPv4 model boundaries:** Stateful inspection, return traffic, IPv6, NAT, object/service groups, and dynamic time-based ACL expiry are outside the IOS ACL model.
- **Read-only assessment:** FPI never contacts production networks or modifies firewall rules; zero observed traffic never proves safe removal without human verification.
- **Offline degradation:** When the local Batfish service (`127.0.0.1:9996`) is unavailable, Batfish-dependent categories report `"Not assessed — Batfish backend unavailable."` and never substitute Python approximations.
