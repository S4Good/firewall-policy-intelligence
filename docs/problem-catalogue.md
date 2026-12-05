# Problem catalogue and fixture expectations

P01–P12 are generic benchmark labels, not Nexora-specific detector logic. The independent
synthetic dataset project maintains hand-authored expected examples separately from
operational files. Each category has positive and negative reference cases. Benchmark truth
distinguishes confirmed examples, candidates, intentional exceptions, and unknown cases.
An unknown is not a negative and must not be reported as a confirmed defect.

| ID | Category | Evidence expected in this benchmark |
|---|---|---|
| P01 | Duplicate rules | Same firewall/ACL, match, and action on distinct rule IDs. Similar but non-identical service ports are a negative control. |
| P02 | Redundant rules | Same-action shadowed entries are removal candidates; Batfish differential filtering checks the generated removal snapshot. A narrow-first/broad-later pair is a negative control. |
| P03 | Fully shadowed rules | Earlier rule covers the complete later match space; disjoint networks are a negative control. |
| P04 | Partially shadowed rules | Earlier deny covers part of a later permit's match space; disjoint rules are a negative control. |
| P05 | Conflicting rules | Overlapping match spaces have different actions; same-action overlap is a negative control. |
| P06 | Unused rules | A complete 365-day window with zero hits is a positive control. The current detector labels this candidate; the fixture expects confirmed. Recorded hits are negative; missing telemetry is unknown, never zero. |
| P07 | Overly permissive rules | A reachable broad permit is a review candidate under the scope heuristic. An approved administration exception is intentional. Complete business-allowlist compliance is not tested. |
| P08 | Obsolete rules | A rule references the fixture's retired application. The current detector labels this candidate; the fixture expects confirmed. An active application is a negative control. Historical traffic requires dependency review. |
| P09 | Segmentation violations | Modeled Guest-to-Database forwarding violates the implemented trust baseline; approved backup administration is a control. Model success does not establish host/service delivery. |
| P10 | Cross-firewall inconsistencies | ACLs selected through the same approved policy give different actions for a shared packet. A matching sampled pair is a negative control, not proof of complete equivalence. |
| P11 | Expired temporary rules | Expiration precedes the configured assessment date. A valid in-date temporary rule is intentional. |
| P12 | Governance failures | Missing justification/owner and stale review evidence are positive; fully documented, recently reviewed rules are negative. |

The reference examples are purpose-built to expose semantic distinctions. Some categories
can legitimately co-occur (for example, exact duplicates can also make the later rule
unreachable). Assessment records therefore do not count distinct defective rules. The
rule register deduplicates rule IDs while retaining categories and evidence roles; P12
governance records are also separated from P01–P11 rule/policy records.

Fixture expectations remain unchanged when observed statuses differ. The benchmark shows
strict classification and detection-only matching separately, including the P06/P08
status disagreements. These selected controls do not establish production accuracy or
accuracy on unannotated enterprise records. Operational telemetry includes both measured
zero and missing observations so consumers can preserve evidentiary uncertainty.

See [benchmarking.md](benchmarking.md) for metric definitions and
[policy-context-checks.md](policy-context-checks.md) for P07/P09/P10 assumptions.

