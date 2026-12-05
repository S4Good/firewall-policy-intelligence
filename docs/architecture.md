# Assessment architecture

FPI consumes a dataset folder selected by `--dataset-dir` or `FPI_DATASET_DIR`. The folder
is external to the assessment repository and provides only operational data.

```mermaid
flowchart TD
  D["Operational dataset"] --> V["Validate and normalize"]
  V --> B["Batfish + Python policy checks"]
  V --> M["DuckDB + Go / Mangle"]
  V --> P["OPI + Python governance"]
  B --> A["Record aggregation"]
  M --> A
  P --> A
  A --> R["Reports and dashboard"]
  A --> C["Optional benchmark comparison"]
  T["Reference expectations"] --> C
```

| Layer | Responsibility |
|---|---|
| `fpi.ingestion` | Read required operational CSV, JSON, and Parquet files. Never loads ground truth. |
| `fpi.schema` | Check required columns, IDs, CIDRs, port ranges, and foreign keys. |
| `fpi.normalization` | Convert CSV values to typed booleans, integers, dates, and timestamps. |
| `fpi.adapters` | Translate data to the Mangle boundary or invoke Pybatfish. |
| `reasoning/mangle` | Evaluate fixed declarative policy rules in the Go/Mangle executable. |
| `fpi.process_intelligence` | Call OPI APIs, then run separately labeled business-policy checks. |
| `fpi.findings` | Preserve finding evidence and roles; separate rule/policy and governance records and produce distinct-rule summaries. |
| `fpi.benchmarking` | The only component permitted to open `*_expected_findings.json`. |
| `fpi.visualization` | Build Plotly summary figures from unified finding objects. |
| `fpi.reporting` | Write JSON, findings CSV, a unique-rule register, technical Markdown and standalone executive HTML. |

Detection uses the supplied rule IDs, addresses, zone metadata and policy links;
fixture expected findings are not detector inputs. A benchmark is opt-in (`--benchmark`).
The benchmark compares exact category/subject-rule sets and reports strict-status and
detection-only scores separately for annotated controls.

The components share normalized operational data and supplementary Python logic. This
collaboration is distinct from ground-truth isolation: it does not make their findings
independent confirmations. P07, P09 and P10 depend on the explicit assumptions documented
in [policy-context-checks.md](policy-context-checks.md).

## Network model and evidence roles

The synthetic-data project owns the full Cisco IOS snapshots, including interfaces,
ACL attachments and OSPF routing. FPI imports them into a local Batfish backend and saves
query answers alongside metadata/process evidence. Packet-model results do not establish
live host or service availability. OPI supplies process metrics; the separate governance
checks produce approval/review findings.

Each finding is counted once globally. A cross-firewall finding is associated with each
involved device, so firewall totals are non-additive. The unique-rule register lists each
referenced rule once and records its categories and roles. In P10, policy-linked subject
rules select the comparison; `effective_rule_ids` identify the rules actually matched by
the witness. These roles must not be conflated in remediation or benchmark matching.

## Saved assessment and report revisions

Assessment files contain the original component status, timings, evidence and dates.
Rendering them does not contact the backend. A reporting revision can correct aggregation,
metric definitions or line attribution from saved answers and matching input files;
it must record that provenance and cannot claim a fresh Batfish verification. A new
assessment uses the configured local services and reports unavailable components explicitly.

