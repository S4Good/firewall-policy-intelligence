# Process intelligence and governance

`fpi.process_intelligence` uses the installed Open Process Intelligence 0.1.0 API:

* `opi.discovery.discover_process` for directly-follows relations and start/end activities.
* `opi.analytics.discover_variants` for process variants.
* `opi.analytics.analyze_performance` for case throughput statistics.
* `opi.analytics.analyze_bottlenecks` for transition duration statistics.

These metrics are marked as originating from Open Process Intelligence in the assessment
report. The current event schema uses `case_id`, `activity`, and `timestamp`; FPI maps the
actual input timestamp column to OPI's API.

Approval completeness and review policies are not treated as OPI discoveries. FPI's
separate deterministic checks report explicit `change_implemented_without_approval`
events, approval-to-review delays over the configurable `--review-sla-days`, missing
rule owners or justifications, and reviews older than `--rule-review-interval-days`.
Their `source_engine` is `fpi-custom-governance-check`.

These checks depend on the input event log and assessment-policy thresholds. They do not
establish that a workflow was actually approved outside the supplied records.

