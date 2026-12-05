"""Detailed technical Markdown assessment report from genuine multi-engine outputs."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE
from fpi.reporting.provenance import resolve_execution_provenance


def _fmt_days(seconds: float | int | None) -> str:
    if seconds is None:
        return "N/A"
    return f"{float(seconds) / 86400.0:.2f} d"


def _fmt_seconds(seconds: float | int | None) -> str:
    if seconds is None:
        return "N/A"
    return f"{float(seconds):.3f} s"


def _sample_mangle_proofs(findings: list[dict[str, Any]], limit: int = 6) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    seen_buckets: set[tuple[str, str]] = set()
    for finding in findings:
        if finding.get("source_engine") != "mangle-go" or not finding.get("proof"):
            continue
        bucket = (str(finding["category_id"]), str(finding["status"]))
        if bucket in seen_buckets:
            continue
        seen_buckets.add(bucket)
        selected.append(finding)
        if len(selected) >= limit:
            break
    return selected


def _sample_batfish_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    seen_cats: set[str] = set()
    for finding in findings:
        if not str(finding.get("source_engine", "")).startswith("pybatfish"):
            continue
        cat = str(finding["category_id"])
        if cat in seen_cats:
            continue
        seen_cats.add(cat)
        selected.append(finding)
    return selected


def render_markdown_report(
    report: dict[str, Any],
    reference_benchmark: dict[str, Any] | None = None,
    *,
    report_generated_at: str | None = None,
) -> str:
    """Render a comprehensive, evidence-backed technical Markdown assessment report."""
    summary = report["summary"]
    inv = summary["inventory"]
    fsum = summary["findings"]
    telemetry = summary["usage_telemetry"]
    obsolete = summary["obsolete_references"]
    temp = summary["temporary_rules"]
    gov = summary["governance"]
    coverage = summary["assessment_coverage"]
    engines_avail = summary["engine_availability"]
    timings = report["execution_timings_seconds"]
    opi = report["engines"]["opi"]
    batfish = report["batfish"]
    technical = Counter(f["status"] for f in report["findings"] if f["category_id"] != "P12")
    governance = Counter(f["status"] for f in report["findings"] if f["category_id"] == "P12")
    provenance = resolve_execution_provenance(report, report_generated_at=report_generated_at)
    bf_ok = provenance["batfish_ok"]

    executed_count = sum(1 for row in coverage if row["execution_state"] == "executed")
    batfish_summary_line = (
        f"{provenance['batfish_summary_prefix']} "
        f"(`Batfish {batfish.get('component_versions', {}).get('Batfish', '')}`): "
        f"{len(batfish.get('parse_results', []))} device configs parsed (`PASSED`), "
        f"{batfish.get('diagnostics', {}).get('init_issues_count', 0)} init issues, "
        f"{batfish.get('diagnostics', {}).get('parse_warnings_count', 0)} parse warnings, "
        f"{batfish.get('diagnostics', {}).get('layer3_edge_count', 0)} Layer 3 edges, "
        f"{batfish.get('diagnostics', {}).get('route_count', 0)} routes."
        if bf_ok
        else f"**{batfish.get('display_status', BATFISH_UNAVAILABLE_MESSAGE)}** "
        "Packet-space and reachability categories were not assessed."
    )

    lines: list[str] = [
        "# Firewall Policy Intelligence — Detailed Technical Assessment",
        "",
        "> **Synthetic Enterprise Notice:** This report assesses the synthetic dataset for "
        "**Nexora GmbH**, a **fictional enterprise** maintained in the independent "
        "`synthetic-firewall-enterprise` repository. All firewalls, network configurations, "
        "telemetry, and change-management logs are synthetic. This is a read-only assessment; "
        "no firewall configurations were modified and no production systems were accessed. "
        "**Priorities describe simulated scenarios, not findings about a real organization.** "
        "**No accuracy claim is made for unlabeled enterprise records.**",
        "",
        "## 1. Executive Summary",
        "",
        f"- **Dataset ID:** `{report.get('dataset_id')}` (synthetic: `{report.get('synthetic')}`)",
        f"- **Dataset Assessment Date:** `{provenance['dataset_assessment_date']}`",
        f"- **Execution Provenance:** `{provenance['mode']}` — {provenance['mode_label']}",
        f"- **Engine Execution Timestamp (UTC):** `{provenance['executed_at_display']}`",
        f"- **Report Generated Timestamp (UTC):** `{provenance['report_generated_at']}`",
        f"- **Category Coverage:** **{executed_count} / {len(coverage)}** problem categories "
        "genuinely evaluated.",
        f"- **Scope Assessed:** **{inv['firewalls']} firewalls**, **{inv['firewall_rules']} "
        f"firewall rules** ({inv['enabled_rules']} enabled, {inv['disabled_rules']} disabled, "
        f"{inv['temporary_rules']} temporary), **{inv['network_zones']} network zones**, "
        f"**{inv['applications']} applications**, **{inv['assets']} assets**, "
        f"**{inv['usage_records']:,} daily usage records**, and "
        f"**{inv['change_requests']} change requests** ({inv['change_events']:,} events).",
        f"- **Rule/policy assessment (P01–P11):** {sum(technical.values()):,} records: "
        f"**{technical['confirmed']:,} confirmed**, **{technical['candidate']:,} candidate**, "
        f"{technical['unknown']:,} unknown and {technical['intentional_exception']:,} exceptions.",
        f"- **Governance assessment (P12):** **{sum(governance.values()):,} records**, "
        f"including {governance['confirmed']:,} confirmed process/review observations.",
        f"- **Combined assessment records:** {fsum['total_findings']:,}, referencing "
        f"{fsum['unique_affected_rules']:,} unique subject rules. Governance records dominate "
        "this count; it is not the number of packet-filtering defects. A rule can be referenced "
        "in several categories. Unknowns and approved exceptions are separate from defects.",
        "- **Unique-rule register:** [rule_summary.csv](rule_summary.csv) lists each referenced "
        "rule once with its categories, record counts and evidence roles.",
        f"- **Usage Telemetry Completeness (DuckDB):** "
        f"**{telemetry['record_completeness_pct']:.2f}%** complete "
        f"({telemetry['complete_records']:,} / {telemetry['total_records']:,}); "
        f"**{telemetry['rules_with_complete_telemetry']} / {inv['firewall_rules']}** rules "
        f"({telemetry['rule_completeness_pct']:.2f}%) have full "
        f"{telemetry['observation_days']}-day coverage.",
        f"- **Batfish Packet-Space & Reachability Status:** {batfish_summary_line}",
        f"- **Total Pipeline Execution Time:** {_fmt_seconds(timings.get('total_seconds'))}.",
        "",
        "## 2. Scope, Architecture, and Engine Attribution",
        "",
        "1. **Python + DuckDB:** Operational ingestion, strict IPv4 schema validation, "
        "normalization, and SQL usage-telemetry completeness/zero-hit analytics.",
        "2. **Batfish / Pybatfish (`127.0.0.1:9996`):** Cisco IOS device parsing, OSPF routing "
        "and Layer 3 topology modeling, `filterLineReachability` (P03), differential "
        "`compareFilters` (P02), `findMatchingFilterLines` + `searchFilters` (P04, P05, P07), "
        "modeled boundary `reachability` + `testFilters` (P09), and cross-firewall "
        "`testFilters` (P10).",
        "3. **Go + Google Mangle (`codeberg.org/TauCeti/mangle-go` v0.7.0):** Declarative policy "
        "reasoning with extensional provenance proofs for P01, P06, P08, P11, and approved "
        "exceptions.",
        "4. **Open Process Intelligence (`open-process-intelligence` v0.1.0):** Directly-follows "
        "process discovery, variants, case throughput, and potential bottleneck transitions.",
        "5. **FPI Custom Governance Checks (`fpi-custom-governance-check`):** Separate "
        f"deterministic checks for P12 (unapproved implementations, review SLA > "
        f"{gov.get('review_sla_days')} d, review interval > "
        f"{gov.get('rule_review_interval_days')} d, missing owner/justification).",
        "6. **Supplementary policy logic:** Python selects broad-access candidates for P07, "
        "applies a low-to-high-trust baseline for P09, and links shared policy subjects for P10. "
        "These components collaborate; they are not independent validators. See "
        f"[policy-context-checks.md](../../docs/policy-context-checks.md). "
        f"{provenance['p09_trace_label']} exits the modeled network toward Database; "
        "it does not establish host/service delivery.",
        "7. **Ground-Truth Isolation:** Detection engines never read `*_expected_findings.json`; "
        "ground truth is loaded solely by `fpi.benchmarking.compare` when `--benchmark` is passed.",
        "",
        "## 3. Engine Availability, Execution Time, and Coverage Matrix",
        "",
        "### Engine Availability and Runtime",
        "",
        f"| Engine | Version | {provenance['engine_table_status_header']} "
        "| Analysis Status | Runtime | Scope |",
        "|---|---|---|---|---:|---|",
    ]
    if provenance["is_offline_refresh"]:
        marker = lines.index("## 1. Executive Summary")
        rev_prefix = (
            f"Reporting correction: **{provenance['revision_date']}**. "
            if provenance["revision_date"]
            else ""
        )
        lines[marker:marker] = [
            f"{rev_prefix}Recomputed from saved evidence; this is not a new Batfish scan. "
            "Engine statuses and timings describe the original assessment.",
            "",
        ]
    elif provenance["is_unspecified"]:
        marker = lines.index("## 1. Executive Summary")
        lines[marker:marker] = [
            f"{provenance['disclaimer']}",
            "",
        ]
    for eng in engines_avail:
        status_label = eng.get("display_status") or eng.get("status", "unknown")
        lines.append(
            f"| {eng['name']} (`{eng['engine_id']}`) | `{eng['version']}` | "
            f"{status_label} | `{eng['analysis_status']}` | "
            f"{_fmt_seconds(eng.get('execution_time_seconds'))} | {eng['scope']} |"
        )

    component_seconds = sum(float(e.get("execution_time_seconds") or 0) for e in engines_avail)
    total_seconds = float(timings.get("total_seconds") or 0)
    lines.extend(
        [
            "",
            f"Listed components total {_fmt_seconds(component_seconds)}; "
            f"pipeline wall-clock is {_fmt_seconds(total_seconds)}. "
            f"The remaining {_fmt_seconds(max(0.0, total_seconds - component_seconds))} "
            "covers work outside component timers, including ingestion, normalization, "
            f"aggregation and orchestration. {provenance['timing_note']}",
            "",
            "### Assessment Coverage Matrix (P01–P12)",
            "",
            "| Category | Title | State | Engine | Total | Confirmed | Candidate | "
            "Unknown | Exceptions | Detail |",
            "|---|---|---|---|---:|---:|---:|---:|---:|---|",
        ]
    )
    for row in coverage:
        state = row["execution_state"]
        if row["finding_count"] is None:
            counts_str = "Not assessed | Not assessed | Not assessed | Not assessed | Not assessed"
        else:
            counts_str = (
                f"{row['finding_count']} | {row['confirmed']} | {row['candidate']} | "
                f"{row['unknown']} | {row['intentional_exception']}"
            )
        lines.append(
            f"| `{row['category_id']}` | {row['title']} | `{state}` | {row['engine']} | "
            f"{counts_str} | {row['detail']} |"
        )

    lines.extend(
        [
            "",
            "### Batfish Snapshot Parsing, Topology, and Reachability Diagnostics",
            "",
            f"- **Backend Status:** `{batfish.get('status')}` — "
            f"**{batfish.get('display_status', BATFISH_UNAVAILABLE_MESSAGE)}**",
            f"- **Analysis Status:** `{batfish.get('analysis_status')}`",
        ]
    )
    if bf_ok:
        diag = batfish.get("diagnostics", {})
        lines.extend(
            [
                f"- **Questions Executed:** `{', '.join(batfish.get('questions_executed', []))}`",
                f"- **Diagnostics:** `{len(batfish.get('parse_results', []))}` files parsed "
                f"(`{', '.join(batfish.get('parse_status_values', []))}`), "
                f"`{diag.get('init_issues_count', 0)}` init issues, "
                f"`{diag.get('parse_warnings_count', 0)}` parse warnings, "
                f"`{diag.get('vi_conversion_warnings_count', 0)}` conversion warnings, "
                f"`{diag.get('interface_count', 0)}` interfaces, "
                f"`{diag.get('layer3_edge_count', 0)}` Layer 3 edges, "
                f"`{diag.get('route_count', 0)}` routes.",
                f"- **P02 Differential `compareFilters`:** "
                f"`{batfish.get('p02_differential_verification', {})}`",
            ]
        )
        seg_checks = batfish.get("segmentation_checks", [])
        if seg_checks:
            lines.extend(
                [
                    "",
                    "#### Batfish Modeled Segmentation Reachability Checks",
                    "",
                    "| Source Zone | Destination Zone | Reachable | Permitting Rule | Status |",
                    "|---|---|---|---|---|",
                ]
            )
            for chk in seg_checks:
                lines.append(
                    f"| `{chk['source_zone']}` | `{chk['destination_zone']}` | "
                    f"`{chk['reachable']}` | `{chk.get('permitting_rule_id', '—')}` | "
                    f"`{chk['status']}` |"
                )
        xfw_checks = batfish.get("cross_firewall_checks", [])
        if xfw_checks:
            lines.extend(
                [
                    "",
                    "#### Batfish Cross-Firewall Policy Consistency Checks (`testFilters`)",
                    "",
                    "| Policy ID | Policy-linked Rules | Witness Actions | Consistent for Probe |",
                    "|---|---|---|---|",
                ]
            )
            for chk in xfw_checks:
                acts = ", ".join(
                    f"{fw}: {act}" for fw, act in sorted(chk["effective_actions"].items())
                )
                lines.append(
                    f"| `{chk['policy_id']}` | `{', '.join(chk['rule_ids'])}` | "
                    f"`{acts}` | `{chk['consistent']}` |"
                )

    lines.extend(
        [
            "",
            "## 4. Actual Enterprise Findings",
            "",
            "### Findings by Category and Status",
            "",
            "| Category | Title | Classification Status | Count |",
            "|---|---|---|---:|",
        ]
    )
    for item in fsum["by_category_and_status"]:
        lines.append(
            f"| `{item['category_id']}` | {item['category_title']} | "
            f"`{item['status']}` | {item['count']:,} |"
        )

    lines.extend(
        [
            "",
            "### Assessment Records by Firewall",
            "",
            "Device counts are not additive: a cross-firewall record appears under every "
            "involved device, while the global total counts its finding ID once.",
            "",
            "| Firewall | Name | Location | Rules | Affected | Total | Confirmed | "
            "Candidate | Unknown | Exceptions |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for fw in fsum["by_firewall"]:
        lines.append(
            f"| `{fw['firewall_id']}` | {fw['name']} | {fw['location']} | "
            f"{fw['total_rules']} | {fw['unique_affected_rules']} | {fw['total_findings']} | "
            f"{fw['confirmed']} | {fw['candidate']} | {fw['unknown']} | "
            f"{fw['intentional_exception']} |"
        )

    lines.extend(
        [
            "",
            "### Telemetry Completeness (DuckDB), Obsolete References, and Temporary Rules",
            "",
            f"- **Telemetry (DuckDB v{telemetry.get('version', 'N/A')}):** "
            f"{telemetry['complete_records']:,} / {telemetry['total_records']:,} complete "
            f"({telemetry['record_completeness_pct']:.2f}%); "
            f"{telemetry['missing_records']:,} missing rows; "
            f"{telemetry['rules_with_complete_zero_hits_count']} complete-window zero-hit "
            f"rules (`{', '.join(telemetry['rules_with_complete_zero_hits'])}`); "
            f"{telemetry['total_observed_hits']:,} observed hits.",
            f"- **Obsolete References:** {obsolete['retired_applications_count']} retired "
            f"application (`APP-13`), {obsolete['decommissioned_assets_count']} decommissioned "
            f"assets, {obsolete['rules_referencing_retired_applications_count']} rules "
            f"referencing retired apps "
            f"({obsolete['retired_application_rules_with_observed_hits_count']} have historical "
            f"{obsolete['retired_application_rules_total_observed_hits']:,} observed hits); "
            f"{obsolete['rules_exact_cidr_match_decommissioned_asset_count']} direct /32 CIDR "
            f"matches; {obsolete['rules_broad_cidr_covering_decommissioned_asset_count']} broad "
            "CIDR overlaps. Historical window totals do not establish post-retirement use. "
            "Validate inventory, retirement timing and dependencies before changes; finding "
            "severity does not quantify the disruption risk of removing the rule.",
            f"- **Temporary Rules:** {temp['total_temporary_rules']} total "
            f"({temp['expired_count']} expired `P11 confirmed`, "
            f"{temp['approved_in_date_exception_count']} approved in-date exception). Enabled "
            "temporary rules are exported to Cisco IOS ACLs with expiry remarks, noting IOS "
            "stateless ACLs do not enforce calendar expiry automatically.",
            "",
            "### Custom Governance Violations (Separate from OPI)",
            "",
            f"- **Origin:** `{gov['origin']}` | **Total:** {gov['total_violations']:,} across "
            f"{gov['unique_rules_with_violations']} unique rules | "
            f"Thresholds: SLA = {gov['review_sla_days']} d, review interval = "
            f"{gov['rule_review_interval_days']} d.",
            "",
            "| Governance Violation Reason | Count |",
            "|---|---:|",
        ]
    )
    for reason, count in gov["by_reason"].items():
        lines.append(f"| {reason} | {count:,} |")

    lines.extend(
        [
            "",
            "## 5. Process Intelligence (Genuine OPI Results)",
            "",
            f"- **Engine:** {opi['engine']} `v{opi['version']}` "
            f"({_fmt_seconds(opi.get('execution_time_seconds'))}) | "
            f"**Cases:** {opi['case_count']:,} | **Events:** {opi['event_count']:,}",
            f"- **Throughput:** Mean **{_fmt_days(opi['throughput_seconds']['mean_seconds'])}**, "
            f"Median **{_fmt_days(opi['throughput_seconds']['median_seconds'])}**, "
            f"P90 **{_fmt_days(opi['throughput_seconds']['p90_seconds'])}**, "
            f"Max **{_fmt_days(opi['throughput_seconds']['max_seconds'])}**.",
            "",
            "| # | Process Variant | Cases | Share (%) |",
            "|---:|---|---:|---:|",
        ]
    )
    for idx, var in enumerate(opi["variants"], start=1):
        path_str = " -> ".join(f"`{act}`" for act in var["activities"])
        lines.append(f"| {idx} | {path_str} | {var['case_count']:,} | {var['percentage']:.1f}% |")

    lines.extend(
        [
            "",
            "| Source Activity | Target Activity | Freq | Mean | Median | P90 | Max |",
            "|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    for bn in opi["bottlenecks"]:
        lines.append(
            f"| `{bn['source_activity']}` | `{bn['target_activity']}` | {bn['frequency']:,} | "
            f"{_fmt_days(bn['mean_seconds'])} | {_fmt_days(bn['median_seconds'])} | "
            f"{_fmt_days(bn['p90_seconds'])} | {_fmt_days(bn['max_seconds'])} |"
        )

    lines.extend(
        [
            "",
            "## 6. Genuine Engine Evidence (Batfish & Mangle)",
            "",
        ]
    )
    for bf_sample in _sample_batfish_findings(report["findings"]):
        lines.extend(
            [
                f"### `{bf_sample['finding_id']}` — {bf_sample['category_id']} "
                f"({bf_sample['status']}, `{bf_sample['source_engine']}`)",
                "",
                f"- **Subjects:** {', '.join(f'`{s}`' for s in bf_sample['subject_ids'])}",
                f"- **Summary:** {bf_sample['summary']}",
                f"- **Review:** {bf_sample.get('recommended_review', '')}",
                "",
                "```json",
                json.dumps(
                    bf_sample.get("evidence", []), indent=2, ensure_ascii=False, sort_keys=True
                ),
                "```",
                "",
            ]
        )

    for sample in _sample_mangle_proofs(report["findings"]):
        lines.extend(
            [
                f"### `{sample['finding_id']}` — {sample['category_id']} "
                f"({sample['status']}, `mangle-go`)",
                "",
                f"- **Subjects:** {', '.join(f'`{s}`' for s in sample['subject_ids'])}",
                f"- **Summary:** {sample['summary']}",
                "",
                "```text",
                str(sample.get("proof", "")).rstrip(),
                "```",
                "",
            ]
        )

    if reference_benchmark:
        positive_controls = reference_benchmark.get("positive_controls", [])
        strict_matches = sum(
            c.get("strict_status_match", c["expected_status"] == c["detected_status"])
            for c in positive_controls
        )
        detection_matches = sum(
            c.get("detection_only_match", c["detected_status"] in {"confirmed", "candidate"})
            for c in positive_controls
        )
        lines.extend(
            [
                "## 7. Reference Benchmark on Annotated Controls (P01–P12)",
                "",
                "Evaluated against `reference_expected_findings.json` (50 rules). Reference "
                "controls validate engine behavior and **do not measure accuracy on unlabeled "
                "enterprise rules**.",
                "",
                f"- **Exact classification:** {strict_matches}/{len(positive_controls)}; "
                f"**detection only:** {detection_matches}/{len(positive_controls)}. Exact "
                "classification requires the same category, rule set and status; detection "
                "accepts confirmed or candidate for the same positive control.",
                "- Negative-control collisions concern annotated negatives only. They are "
                "not global false-positive estimates. Unlabeled fixture and enterprise "
                "records are not scored as positives or negatives.",
                f"- Confirmed truth cases: **{reference_benchmark['confirmed_truth_count']}** | "
                f"Strict confirmed matches: "
                f"**{reference_benchmark['strict_confirmed_matches']}** | "
                f"Conservative candidate-only: "
                f"**{len(reference_benchmark['confirmed_cases_only_matched_as_candidate'])}**",
                f"- Candidate truth matches: "
                f"**{reference_benchmark['candidate_truth_matches']} / "
                f"{reference_benchmark.get('candidate_truth_count', 0)}** | "
                f"Unknown cases matched: "
                f"**{reference_benchmark.get('unknown_matched_count', 0)} / "
                f"{reference_benchmark.get('unknown_truth_count', 0)}**",
                f"- Intentional exceptions: "
                f"**{reference_benchmark['intentional_exception_detection_count']} / "
                f"{reference_benchmark['intentional_exception_truth_count']}** | "
                f"Negative-control collisions: "
                f"**{len(reference_benchmark['negative_case_collisions'])}**",
                "",
            ]
        )
        if reference_benchmark.get("by_category"):
            lines.extend(
                [
                    "| Cat | Title | Positive (Expected -> Observed) | "
                    "Negative (Expected -> Observed) | Negative collisions | "
                    "Strict misses | Detection misses | Engines |",
                    "|---|---|---|---|---:|---:|---:|---|",
                ]
            )
            for row in reference_benchmark["by_category"]:
                pos_s = "; ".join(
                    f"{','.join(c['rule_ids'])}: {c['expected_status']}->{c['detected_status']}"
                    for c in row["positive_cases"]
                )
                neg_s = "; ".join(
                    f"{','.join(c['rule_ids'])}: {c['expected_status']}->{c['detected_status']}"
                    for c in row["negative_cases"]
                )
                eng_s = ", ".join(row["engines"]) or "—"
                strict_misses = sum(
                    not c.get("strict_status_match", c["expected_status"] == c["detected_status"])
                    for c in row["positive_cases"]
                )
                detection_misses = sum(
                    not c.get(
                        "detection_only_match", c["detected_status"] in {"confirmed", "candidate"}
                    )
                    for c in row["positive_cases"]
                )
                lines.append(
                    f"| `{row['category_id']}` | {row['title']} | `{pos_s}` | `{neg_s}` | "
                    f"{row['false_positive_count']} | {strict_misses} | "
                    f"{detection_misses} | `{eng_s}` |"
                )
            lines.append("")
        for disc in reference_benchmark.get("classification_discrepancies", []):
            lines.append(
                f"- **Discrepancy `{disc['category_id']}` ({', '.join(disc['rule_ids'])}):** "
                f"Truth `{disc['ground_truth_status']}` vs Engine `{disc['engine_status']}` "
                f"(ground truth unmodified). {disc['rationale']}"
            )
        lines.append("")

    lines.extend(
        [
            "## 8. Prioritized Human Review for the Synthetic Scenario",
            "",
            "1. **Access review — Validate the Trust-Baseline Finding (`P09`):** Review and "
            "validate low-trust (`GUEST`) to high-trust (`DATABASE`) TCP/5432 forwarding against "
            f"authoritative policy; {provenance['p09_md_trace_label']} reaches a modeled boundary, "
            "not a live service.",
            "2. **High — Resolve Conflicts, Cross-Firewall Drift, Expiry & Governance "
            "(`P05`, `P10`, `P11`, `P12`, `P01`, `P03`):** Reconcile opposing permit/deny pairs, "
            "align `POL-CUSTOMER-API` across `FW-01` and `FW-02`, remediate expired temporary "
            "rules, audit unapproved changes, and complete overdue rule attestations.",
            "3. **Review — Assess Candidates (`P02`, `P04`, `P06`, `P07`, `P08`):** "
            "Narrow broad wildcard access (`P07`), review differential-equivalent redundant lines "
            "(`P02`) and partial shadowing (`P04`), and verify owners/traffic before acting on "
            "zero-hit (`P06`) or retired-application (`P08`) candidates.",
            "4. **Operational Hygiene — Restore Telemetry Blind Spots (`P06 unknown`):** Fix "
            "incomplete daily hit-counter collection before evaluating utilization.",
            "",
            "## 9. Remaining Limitations",
            "",
            "- **Fictional Synthetic Data Only:** Nexora GmbH is a fictional enterprise; "
            "synthetic results do not establish production accuracy.",
            "- **Unlabeled Enterprise Records:** No accuracy claim is made for unlabeled "
            "enterprise rules.",
            "- **Stateless IPv4 ACL Model:** Stateful session tracking, return traffic, NAT, "
            "IPv6, object groups, and dynamic time-based ACL expiry are not modeled.",
            "- **Read-Only Assessment:** No automatic firewall modifications are performed; all "
            "remediation requires qualified human review and formal change control.",
            "",
        ]
    )
    return "\n".join(lines)


def write_markdown_report(
    report: dict[str, Any],
    output_path: Path | str,
    reference_benchmark: dict[str, Any] | None = None,
    *,
    report_generated_at: str | None = None,
) -> None:
    path = Path(output_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_markdown_report(
            report,
            reference_benchmark=reference_benchmark,
            report_generated_at=report_generated_at,
        ),
        encoding="utf-8",
        newline="\n",
    )
