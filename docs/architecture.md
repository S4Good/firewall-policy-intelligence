# Assessment architecture

FPI consumes a dataset folder selected by `--dataset-dir` or `FPI_DATASET_DIR`. The folder
is external to the assessment repository and provides only operational data.

```text
External dataset
      |
      v
Ingestion --> Schema validation --> Normalization
                                |             |
                                +-------> Engine adapters
                                           |-- genuine Mangle (Go)
                                           |-- Pybatfish (optional local backend)
                                           |-- OPI process analytics
                                           |-- separate deterministic governance checks
                                                   |
                                                   v
                                         Findings aggregation
                                           |             |
                                  Reporting/visualization  Optional benchmarking
                                                            (ground truth only here)
```

| Layer | Responsibility |
|---|---|
| `fpi.ingestion` | Read required operational CSV, JSON, and Parquet files. Never loads ground truth. |
| `fpi.schema` | Check required columns, IDs, CIDRs, port ranges, and foreign keys. |
| `fpi.normalization` | Convert CSV values to typed booleans, integers, dates, and timestamps. |
| `fpi.adapters` | Translate data to the Mangle boundary or invoke Pybatfish. |
| `fpi.reasoning/mangle` | Evaluate fixed declarative policy rules using Mangle Go. |
| `fpi.process_intelligence` | Call OPI APIs, then run separately labeled business-policy checks. |
| `fpi.findings` | Combine engine findings while preserving source/status/evidence. |
| `fpi.benchmarking` | The only component permitted to open `*_expected_findings.json`. |
| `fpi.visualization` | Build Plotly summary figures from unified finding objects. |
| `fpi.reporting` | Serialize assessment output deterministically as JSON. |

The assessment code does not contain Nexora-specific names, addresses, application IDs, or
fixture rule IDs. Dataset-specific policy exceptions are supplied as data facts. A
benchmark is opt-in (`--benchmark`) and is not an input to detection.

