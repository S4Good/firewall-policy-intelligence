# Assessment critique: findings and corrections

Report revision: **2026-12-05**. Source assessment date: **2026-12-04**.
The source is the archived assessment and matching synthetic inputs, not a new scan.

## Verified conclusions

The critique correctly identified a P10 attribution error, ambiguous counting units,
misleading collective coverage wording and a benchmark table that hid status mismatches.
Two numerical concerns were not calculation errors: the per-firewall counts overlap,
and the 799-rule count is dominated by constructed governance dates.

| Topic | What the source establishes | Correction |
|---|---|---|
| P10 rule attribution | FW-01-IN sequence 10 matches ENT-R001; ENT-R016 is the policy-linked rule at sequence 160. FW-02 matches ENT-R017 at sequence 170. | Preserve policy subjects, expose effective matched IDs and scoped mapping evidence. Update remediation guidance and both enterprise/reference evidence. |
| 1,061 vs 1,060 | Exactly one record, P10, is associated with two firewalls. | Keep 1,060 distinct records and label 1,061 firewall associations as non-additive. |
| 986 confirmed | 11 P01–P11 observations plus 975 P12 governance observations. | Separate rule/policy findings from governance in executive and dashboard headlines. |
| 799 rules | 799 overdue-review records; 798 dates are 2026-06-01 (186 days old), plus one older review. | Explain this synthetic-data concentration; show 75 distinct P01–P11 subject rules separately. |
| Overlapping categories | One rule can be a duplicate, redundant, shadowed and zero-hit candidate. | Add a one-row-per-rule register and distinguish subject, policy-subject and effective-match roles. |
| Coverage badge | Batfish contributes to P02, P03, P04, P05, P07, P09 and P10. | Collective 12-category coverage is separate from the saved Batfish run status. |
| Benchmark | 7/9 expected confirmed cases remain confirmed; 3/3 expected candidates match exactly; P06/P08 are candidates instead of confirmed. | Show 10/12 strict classification and 12/12 detection-only matches. Each status disagreement is a strict miss, not a pass. |
| False positives | No positive detection matches the exact keys of the 12 annotated negative controls. | Report 0/12 negative-control collisions, without extrapolating to unlabeled records or production accuracy. |
| HTML tables | Adjacent unspaced cells could flatten into ambiguous strings. | Semantic headings and explicit text whitespace separate values; lengthy registers remain collapsed. |
| Engine independence | Detection does not consume expected-finding labels, but engines and Python policy checks collaborate. | Describe ground-truth isolation accurately and document supplementary logic. |
| P08 usage | 31 rules linked to retired APP-13 have 107,110 historical hits. No retirement effective date is available for comparison. | Require inventory/dependency review; do not infer post-retirement activity or safe removal. Change risk is separate from finding severity. |
| Runtime | Component timers sum to 14.246234 s; total is 15.342693 s. Other timed pipeline work is 1.092104 s, leaving 0.004355 s orchestration overhead. | Label the runtime gap and preserve saved timings. |
| Synthetic framing | Nexora is fictional, with injected scenarios. | Persistent synthetic banner; priorities refer to the simulation. |

The listed status counts, 800 × 365 telemetry rows, assessment-day ordinal, 125/500
unapproved implementations, expired temporary rule and partial-shadowing witness remain
consistent with the archived evidence. They were not changed to force a preferred result.

## Additional scope correction

The P09 saved witness terminates with `EXITS_NETWORK`: it establishes forwarding through
FW-02 toward the Database network boundary, not delivery to a host or application.
Its classification is relative to the implemented low-to-high trust baseline. P07
uses a broad-rule heuristic. Neither substitutes for an authoritative, complete
business allowlist. P10 establishes a discrepancy for its selected packet and comparable
policy scopes; agreeing sampled packets cannot establish complete policy equivalence.

See [policy-context-checks.md](policy-context-checks.md) for the exact selection,
suppression, witness and mapping logic, and [benchmarking.md](benchmarking.md) for score definitions.

## Counting contract

| Unit | Rule/policy P01–P11 | Governance P12 | Combined |
|---|---:|---:|---:|
| Assessment records | 85 | 975 | 1,060 |
| Confirmed records | 11 | 975 | 986 |
| Candidate records | 43 | 0 | 43 |
| Unknown records | 29 | 0 | 29 |
| Approved exceptions | 2 | 0 | 2 |
| Distinct subject rules | 75 | 799 | 799 |

The distinct-rule columns overlap. Unknowns and exceptions are records, not confirmed
defects. Supporting/effective matches are roles, not an automatic declaration that a
rule is defective. Highest-severity rule counts are computed once per rule **within
each domain**, considering confirmed/candidate observations only.

## Reproducibility and validation

`scripts/refresh_saved_reports.py` corrects attribution from the saved matched lines,
CSV rule inventory and snapshot text. It recomputes summaries and renders the reports.
Reference metrics are recomputed from archived annotated control outcomes, without
rerunning engines or creating new observed detections. Original finding IDs, statuses,
flows, assessment date, timings and independent ground truth are preserved.

The JSON revision records the source assessment SHA-256, operational/snapshot file
hashes, mapping corrections and `new_engine_execution=false`.

Validation for this revision:

- 37 Python tests passed with the sibling reference dataset, including scoped evidence
  mapping, counting, exact/detection benchmark matching, ingestion, telemetry,
  report generation and Streamlit test rendering.
- One live-Batfish integration test was skipped because this validation environment has
  no running Batfish service. One fresh Go/Mangle/OPI integration test was deselected
  because this environment has no Go compiler runtime. No Go source was changed.
- Ruff passed. Generated output consistency and repeat rendering were checked.
- A browser layout check could not run: the Chromium executable was unavailable and
  its download was blocked. HTML generation and Streamlit tests passed; visual rendering
  in the user's browser remains to be checked.

The user's Windows screenshot also shows Docker's daemon unavailable. Starting Rancher
Desktop and the existing Batfish container is necessary for a fresh local engine run,
not for opening this corrected standalone report.
