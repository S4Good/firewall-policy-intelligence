# Benchmark matching and metric definitions

## Scope and separation from detection

Operational ingestion accepts only the selected dataset directory. Adapters receive
normalized firewall rules, zones, assets, applications, policies, usage summaries and
change-management evidence. They do not receive expected findings or fixture labels.
Only `fpi.benchmarking.compare` reads the sidecar at
`<dataset-project>/data/ground_truth/<dataset_id>_expected_findings.json`, after detection.
Ground truth is never changed to make an engine result pass.

This is separation of benchmark labels from detection, **not independent validation by
independent engines**. Several adapters share normalized inputs. Batfish establishes
modeled packet behavior; Python policy-context checks join that behavior to declared
business requirements. Their combination is one evidence chain. See the architecture
documentation for those joins and their limits.

The reference dataset has 50 manually specified rules and 12 positive controls, one per
category, plus 12 negative controls. Rules and findings can overlap between categories.
This is a small, partly labelled regression fixture, not a random sample of enterprise
rules. Results do not estimate production accuracy or accuracy across the 800-rule dataset.

## Exact entity matching

The key is `(category_id, complete unordered set of subject rule IDs)`. Rule IDs must be
unique in the validated dataset. Reversing a pair's order does not change the key; a subset,
superset, another category, or an ID mentioned only in evidence does not match. Multiple
findings on a key count as one control. Contradictory statuses are retained as
`conflicting_statuses`; selecting the strongest label would hide an error.

Positive and negative controls are evaluated only at these annotated keys. A negative
pair `{R1, R2}` does not label every singleton or other pair involving either rule. Emitted
findings outside all annotated keys are counted as `unlabelled_finding_count` when the
comparison has the findings available; they are neither automatically false positives
nor silently certified correct.

## Two scores, shown together

| Metric | A positive control matches when | Confirmed expected, candidate observed |
| --- | --- | --- |
| Strict classification | The sole observed status equals the expected status at the exact key | One missing expected label (FN) and one wrong predicted label (FP) |
| Detection only | At least one confirmed or candidate result exists at the exact key | Detected; the status disagreement remains visible separately |

An expected candidate returned as confirmed also fails strict classification. Unknown,
intentional-exception, unavailable and missing results do not satisfy positive detection.
Conflicting statuses never pass strict classification, even if the expected status is
among them. Unknown controls and intentional-exception controls have separate exact-match
counts and do not increase the positive-control denominator.

For the saved reference observations, the reconciliation is:

| Comparison | Matched / expected |
| --- | ---: |
| Confirmed controls, exact status | 7 / 9 |
| Candidate controls, exact status | 3 / 3 |
| All positive controls, strict classification | 10 / 12 |
| All positive controls, detection only | 12 / 12 |
| Unknown controls, exact status | 1 / 1 |
| Intentional exceptions, exact status | 2 / 2 |

P06 and P08 account for both disagreements. Each has strict FN = 1 and strict FP = 1,
but detection-only FN = 0. Across the 12 positive controls, strict TP/FP/FN are 10/2/2;
detection-only TP/FP/FN are 12/0/0. Those numbers describe **annotated controls only**.
Precision, recall and F1 use those scoped counts; a zero denominator is reported as
`null`, not an invented perfect score. In particular, zero collisions on the 12 negative
controls is not a claim of zero false positives among all emitted findings.

A negative-control collision is a confirmed or candidate result at its exact key.
`passed` is retained as a compatibility field meaning only that no such collision was
observed. Absence of a collision does not prove that the detector ran. Check category
execution and availability separately. An unknown result is still unknown.

## Status certainty and change safety

P06's reference truth describes a confirmed zero-hit observation over a covered window.
Requiring human approval before deletion does not itself make that observation uncertain.
Observation confidence and permission to remove a rule are separate fields of judgment.
The current candidate status remains an explicit benchmark error; no status is promoted.

P08's reference truth describes a retired-application reference. This can be established
from inventory without establishing that its access is unnecessary. Historical rule hits
must be compared with the retirement date and application mapping. An aggregate hit total
does not prove post-retirement activity or prove that the retired application generated
the traffic. Preserve the status disagreement and investigate dependencies before removal.

## Saved-report refresh and schema compatibility

`refresh_saved_benchmark(report["benchmark"])` returns a deep copy with metrics recomputed
from stored positive/negative controls and stored unknown/exception observations. It does
not read new truth, reconstruct missing detections, rerun any engine or revalidate evidence.
The result records `metric_basis = "stored_annotated_control_observations"` and
`metric_refresh_runs_engines = false`. A fresh comparison against supplied findings uses
`metric_basis = "exact_entity_join_to_provided_findings"`.

New consumers should read `metrics.strict_classification`, `metrics.detection_only`,
`confusion_matrix` and the explicit `strict_*` / `detection_*` per-category fields.
Legacy per-category `false_positive_count` and `false_negative_count` remain deprecated
detection-only aliases. `candidate_truth_matches` now requires the exact candidate status.
The confusion matrix covers positive controls only; its rows and the separate disagreement
list expose status errors instead of hiding them in an unqualified “0 FP, 0 FN” headline.
