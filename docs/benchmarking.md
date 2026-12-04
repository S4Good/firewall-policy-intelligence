# Benchmarking and ground-truth isolation

Operational ingestion accepts only files in the selected dataset directory. Engine
adapters receive normalized firewalls, rules, zones, assets, applications, policies, usage
summaries, and change-management evidence. They are never passed expected findings or
positive/negative labels.

Only `fpi.benchmarking.compare` reads the benchmark sidecar at
`<dataset-project>/data/ground_truth/<dataset_id>_expected_findings.json`; it is invoked by
`--benchmark` after detections are complete. It compares exact category and subject IDs, reports strict
confirmed matches separately from confirmed reference cases conservatively classified as
candidates, and keeps intentional exceptions separate from positive detections. No
ground-truth file is changed to make an engine test pass.

The reference benchmark is small, manually specified, and category examples can overlap.
Metrics from this fixture are not a production accuracy estimate.
