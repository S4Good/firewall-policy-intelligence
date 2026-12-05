# Assessment critique: findings and corrections

Fresh local re-execution: **2026-12-05** (`2026-12-05T18:25:05Z` reference,
`2026-12-05T18:25:48Z` enterprise). Dataset assessment date: **2026-12-04**.
All engines (Batfish `2026.08.27.3685`, Mangle `v0.7.0`, DuckDB `2.0.1`, OPI `0.1.0`,
and FPI custom governance checks) were re-executed locally against the unchanged synthetic
dataset and snapshots after fixing execution-provenance reporting.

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

## Execution-provenance defect resolution (v0.1.1 preparation)

After the initial 2026-12-05 offline reporting correction, a fresh local re-execution with
Batfish running still rendered `"Saved Batfish run: completed"` and `"Saved-run status"` in
HTML and `"Completed in saved run"` / `"These are saved-run timings."` in Markdown/JSON
because reporting templates hardcoded saved-run wording rather than reading explicit
execution metadata.

Fix implemented:

- Added `src/fpi/reporting/provenance.py` defining explicit execution modes:
  `fresh_engine_execution`, `offline_report_refresh`, and conservative `unspecified`
  (when metadata is absent, a fresh execution is never claimed).
- Updated `run_assessment()` (`src/fpi/assessment.py`), `scripts/assess.py`,
  `scripts/refresh_saved_reports.py`, `src/fpi/reporting/html_report.py`, and
  `src/fpi/reporting/markdown_report.py` so JSON, Markdown, and HTML communicate identical
  provenance and separately display:
  - Dataset assessment date (`2026-12-04`)
  - Actual UTC engine execution timestamp (`executed_at`)
  - Report generation timestamp (`report_generated_at`)
- Verified that fresh Batfish runs display `"Batfish execution: completed"`, offline
  refreshes retain `"Saved Batfish run: completed"` and `"Recomputed from saved evidence;
  this is not a new Batfish scan."`, and unavailable Batfish backends display
  `"Not assessed — Batfish backend unavailable."`.

## Reproducibility and validation

Both `scripts/assess.py` (fresh execution) and `scripts/refresh_saved_reports.py` (offline
report regeneration from archived evidence) remain supported with explicit, mutually
exclusive provenance metadata.

Fresh re-execution validation (`2026-12-05`):

- **Reference benchmark (`2026-12-05T18:25:05Z`, 12.983 s total; Batfish 10.632 s):**
  5 configs parsed (`0` init issues, `0` parse warnings, `10` L3 edges, `111` routes).
  `10/12` strict positive classification (`7/9` confirmed, `3/3` candidate, `2` status
  disagreements on `P06`/`P08`), `12/12` detection-only, `1/1` unknown, `2/2` intentional
  exceptions, `0/12` annotated negative-control collisions.
- **Enterprise assessment (`2026-12-05T18:25:48Z`, 14.853 s total; Batfish 11.126 s,
  Mangle 1.644 s, Governance 0.747 s, DuckDB 0.102 s, OPI 0.059 s):**
  5 configs parsed (`0` init issues, `0` parse warnings, `10` L3 edges, `141` routes).
  `1,060` distinct records (`85` rule/policy across `75` distinct subject rules + `975`
  governance across `799` distinct subject rules), `986` confirmed (`11` `P01`–`P11` +
  `975` `P12`), `43` candidate, `29` unknown, `2` intentional exceptions, `1,061`
  firewall associations, `799` unique referenced rules. P10 retains policy subjects
  `ENT-R016`/`ENT-R017` and effective matches `ENT-R001`/`ENT-R017`.
- All Python tests (including live Batfish, Go/Mangle/OPI integration, execution
  provenance, and dashboard visual/semantic regression tests), both Go Mangle tests,
  Ruff checks, and `git diff --check` pass.

## Dashboard visual-quality & usability review (v0.1.1 preparation)

Manual browser inspection identified broken Streamlit Material icons (`keyboard_double_arrow`,
`arrow_right` rendered as literal text), sidebar horizontal scrolling, hardcoded saved-run
provenance text, redundant identical coverage bars, governance-only rules appearing as
confirmed technical status in Rules, misleading `Proof: no` labels on Batfish findings,
uncalibrated decimal confidence display, and cramped topology/process diagrams.

Fixes implemented and verified in headless Chrome (`1440×1200`, 100% zoom) across all six
pages:

- **Icon & CSS fix:** Removed global `!important` font overrides on `span`/`[class*="css"]`
  in `dashboard/theme.py` and switched `.streamlit/config.toml` to `sans serif`, restoring
  native `Material Symbols Rounded` icon glyphs (`21×21` / `14×14` px) with zero external
  font dependencies and zero sidebar horizontal overflow (`scrollWidth == clientWidth == 249`).
- **Stored-report provenance:** All six pages resolve provenance via
  `fpi.reporting.provenance.resolve_execution_provenance`, displaying dataset assessment
  date, engine execution timestamp, report generation timestamp, and an explicit notice
  that opening the dashboard views stored assessment results without executing engines.
- **Page usability refinements:** Overview (separated technical vs governance metrics,
  executive summary, compact P01–P12 coverage chips), Rules (separated `Tech status` vs
  `Gov status`, human-readable categories, P10 `policy_subject`/`effective_match` roles),
  Findings (domain selector, priority ordering, engine-specific `Evidence` labels,
  prioritized description/impact/review/verification cards, collapsed raw evidence, no
  uncalibrated decimal confidence), Network (600 px topology diagram with outward labels,
  separate modeled P09 boundary violation callout with `EXITS_NETWORK` non-delivery
  qualification), Processes (readable business variant descriptions, unapproved-change and
  review-bottleneck callout, clearer OPI DFG), and Methodology (preserved `10/12` strict,
  `12/12` detection-only, `2` status disagreements, `0` negative-control collisions).
