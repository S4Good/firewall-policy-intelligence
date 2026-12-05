"""Standalone executive report with explicit counting and benchmark units."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE
from fpi.reporting.provenance import resolve_execution_provenance


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _fmt_days(seconds: float | int | None) -> str:
    return "N/A" if seconds is None else f"{float(seconds) / 86400.0:.2f} d"


def _fmt_sec(seconds: float | int | None) -> str:
    return "N/A" if seconds is None else f"{float(seconds):.3f} s"


def _table(headers: list[str], rows: list[list[Any]], caption: str = "") -> str:
    """Use actual whitespace between cells so copied/flattened text stays legible."""
    head = "\n".join(f'<th scope="col">{_esc(cell)} </th>' for cell in headers)
    body = "\n".join(
        "<tr>\n" + "\n".join(f"<td>{_esc(cell)} </td>" for cell in row) + "\n</tr>" for row in rows
    )
    label = f"<caption>{_esc(caption)}</caption>" if caption else ""
    return (
        '<div class="table-scroll"><table>'
        f"{label}<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"
    )


def _domain_counts(findings: list[dict[str, Any]], governance: bool) -> Counter[str]:
    return Counter(str(f["status"]) for f in findings if (f["category_id"] == "P12") == governance)


def _benchmark_counts(benchmark: dict[str, Any]) -> tuple[int, int, int]:
    controls = benchmark.get("positive_controls", [])
    strict = sum(
        c.get("strict_status_match", c["expected_status"] == c["detected_status"]) for c in controls
    )
    detection = sum(
        c.get("detection_only_match", c["detected_status"] in {"confirmed", "candidate"})
        for c in controls
    )
    return strict, detection, len(controls)


def render_html_report(
    report: dict[str, Any],
    reference_benchmark: dict[str, Any] | None = None,
    *,
    report_generated_at: str | None = None,
) -> str:
    """Keep the executive view short; preserve evidence and qualifications on demand."""
    summary = report["summary"]
    inv = summary["inventory"]
    fsum = summary["findings"]
    findings = report["findings"]
    technical = _domain_counts(findings, governance=False)
    governance = _domain_counts(findings, governance=True)
    obsolete = summary["obsolete_references"]
    gov = summary["governance"]
    coverage = summary["assessment_coverage"]
    timings = report["execution_timings_seconds"]
    opi = report["engines"]["opi"]
    batfish = report["batfish"]
    provenance = resolve_execution_provenance(report, report_generated_at=report_generated_at)
    bf_ok = provenance["batfish_ok"]
    executed = sum(c["execution_state"] == "executed" for c in coverage)
    batfish_categories = [c["category_id"] for c in coverage if "batfish" in c["engine"].lower()]
    bf_label = provenance["batfish_label"]
    technical_ids = {
        str(rid) for f in findings if f["category_id"] != "P12" for rid in f["subject_ids"]
    }
    governance_ids = {
        str(rid) for f in findings if f["category_id"] == "P12" for rid in f["subject_ids"]
    }
    associations = sum(len(set(f.get("firewall_ids", []))) for f in findings)
    multi_firewall = sum(len(set(f.get("firewall_ids", []))) > 1 for f in findings)
    distinct = len({str(f["finding_id"]) for f in findings})
    unapproved = gov.get("by_reason", {}).get(
        "Change log explicitly records implementation without approval.", 0
    )
    bypass_pct = 100.0 * unapproved / inv["change_requests"] if inv["change_requests"] else 0.0

    coverage_rows = [
        [
            r["category_id"],
            r["title"],
            r["engine"],
            r["confirmed"] if r["finding_count"] is not None else "Not assessed",
            r["candidate"] if r["finding_count"] is not None else "Not assessed",
            r["unknown"] if r["finding_count"] is not None else "Not assessed",
            r["intentional_exception"] if r["finding_count"] is not None else "Not assessed",
        ]
        for r in coverage
    ]
    category_table = _table(
        [
            "Category",
            "Problem",
            "Contributing components",
            "Confirmed",
            "Candidate",
            "Unknown",
            "Exception",
        ],
        coverage_rows,
        "Assessment records by category and status",
    )
    firewall_table = _table(
        ["Firewall", "Location", "Rules", "Associated records"],
        [
            [f["firewall_id"], f["location"], f["total_rules"], f["total_findings"]]
            for f in fsum["by_firewall"]
        ],
        "Device associations — cross-firewall records count once per involved firewall",
    )
    engine_table = _table(
        ["Component", "Version", provenance["engine_table_status_header"], "Runtime"],
        [
            [
                e["name"],
                e["version"],
                e.get("display_status") or e["status"],
                _fmt_sec(e.get("execution_time_seconds")),
            ]
            for e in summary["engine_availability"]
        ],
    )
    component_seconds = sum(
        float(e.get("execution_time_seconds") or 0) for e in summary["engine_availability"]
    )
    total_seconds = float(timings.get("total_seconds") or 0)
    runtime_note = (
        f"Listed components: {_fmt_sec(component_seconds)}; pipeline wall-clock: "
        f"{_fmt_sec(total_seconds)}. The remaining "
        f"{_fmt_sec(max(0.0, total_seconds - component_seconds))} covers pipeline work outside "
        "these component timers, including ingestion, normalization and aggregation. "
        f"{provenance['timing_note']}"
    )

    rule_rows = fsum.get("rule_summary", [])
    if rule_rows:
        unique_rule_table = _table(
            [
                "Rule",
                "Firewall",
                "Categories",
                "Evidence roles",
                "Rule/policy records",
                "Governance records",
            ],
            [
                [
                    r["rule_id"],
                    r.get("firewall_id", ""),
                    ", ".join(r.get("categories", [])),
                    ", ".join(r.get("roles", [])),
                    r.get("rule_policy_record_count", r.get("technical_record_count", "")),
                    r.get("governance_record_count", ""),
                ]
                for r in rule_rows
            ],
            "Each referenced rule is listed once; categories may overlap",
        )
    else:
        by_rule: dict[str, dict[str, Any]] = {}
        for f in findings:
            for rid in set(f.get("subject_ids", [])):
                row = by_rule.setdefault(str(rid), {"categories": set(), "technical": 0, "gov": 0})
                row["categories"].add(f["category_id"])
                row["gov" if f["category_id"] == "P12" else "technical"] += 1
        unique_rule_table = _table(
            ["Rule", "Categories", "Rule/policy records", "Governance records"],
            [
                [rid, ", ".join(sorted(row["categories"])), row["technical"], row["gov"]]
                for rid, row in sorted(by_rule.items())
            ],
            "Each referenced subject rule is listed once; categories may overlap",
        )

    evidence_items: list[str] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        bucket = (str(finding["category_id"]), str(finding["status"]))
        if bucket in seen or finding["category_id"] == "P12":
            continue
        seen.add(bucket)
        proof = f"<pre>{_esc(finding['proof'])}</pre>" if finding.get("proof") else ""
        evidence_json = json.dumps(
            finding.get("evidence", []), indent=2, ensure_ascii=False, sort_keys=True
        )
        evidence_items.append(
            '<details class="evidence"><summary>'
            f"{_esc(finding['finding_id'])} · {_esc(finding['status'])}"
            '</summary><div class="details-body">'
            f"<p>{_esc(finding['summary'])}</p>"
            f'<p class="muted">Source: {_esc(finding["source_engine"])}</p>'
            f"{proof}<pre>{_esc(evidence_json)}</pre>"
            f"<p>{_esc(finding.get('recommended_review', ''))}</p></div></details>"
        )

    benchmark_html = '<p class="muted">Reference benchmark not supplied.</p>'
    if reference_benchmark:
        bench = reference_benchmark
        strict, detected, positives = _benchmark_counts(bench)
        disagreements = bench.get("status_disagreement_count", detected - strict)
        collisions = len(bench.get("negative_case_collisions", []))
        negative_count = bench.get("negative_case_count", len(bench.get("negative_controls", [])))
        benchmark_rows = []
        for row in bench.get("by_category", []):
            pos = row.get("positive_cases", [])
            exact_misses = sum(
                not c.get("strict_status_match", c["expected_status"] == c["detected_status"])
                for c in pos
            )
            detection_misses = sum(
                not c.get(
                    "detection_only_match", c["detected_status"] in {"confirmed", "candidate"}
                )
                for c in pos
            )
            benchmark_rows.append(
                [
                    row["category_id"],
                    "; ".join(f"{c['expected_status']} → {c['detected_status']}" for c in pos),
                    exact_misses,
                    detection_misses,
                    sum(not c["passed"] for c in row.get("negative_cases", [])),
                ]
            )
        bench_table = _table(
            [
                "Category",
                "Expected → observed status",
                "Strict misses",
                "Detection misses",
                "Negative-control collisions",
            ],
            benchmark_rows,
            "Scores cover annotated controls in the 50-rule reference fixture only",
        )
        discrepancies = "".join(
            f"<p><strong>{_esc(d['category_id'])}:</strong> {_esc(d['rationale'])}</p>"
            for d in bench.get("classification_discrepancies", [])
        )
        candidate_score = (
            f"{bench.get('candidate_truth_matches', 0)}/{bench.get('candidate_truth_count', 0)}"
        )
        unknown_score = (
            f"{bench.get('unknown_matched_count', 0)}/{bench.get('unknown_truth_count', 0)}"
        )
        exception_score = (
            f"{bench.get('intentional_exception_detection_count', 0)}/"
            f"{bench.get('intentional_exception_truth_count', 0)}"
        )
        benchmark_html = f"""
        <div class="score-grid">
          <div><strong>{strict}/{positives}</strong><span>Exact classification</span></div>
          <div><strong>{detected}/{positives}</strong><span>Detection only</span></div>
          <div>
<strong>{collisions}/{negative_count}</strong>
<span>Negative-control collisions</span>
</div>
        </div>
        <p>Exact classification requires the same category, rule set and status. Detection-only
        matching accepts either confirmed or candidate for the same positive control.
        {_esc(bench["strict_confirmed_matches"])}/{_esc(bench["confirmed_truth_count"])}
        expected confirmed cases remain confirmed;
        {candidate_score}
        expected candidate cases are detected. There are <strong>{disagreements}
        classification disagreements</strong>; these are visible strict misses, not hidden
passes.</p>
        <p class="muted">These small, selected controls do not establish precision or recall
        for all 50 fixture rules, the 800-rule dataset, or production networks.</p>
        <details><summary>Matching definitions and category outcomes</summary>
          <div class="details-body">{bench_table}{discrepancies}
          <p>Unknown controls:
{unknown_score}
          matched. Approved exceptions:
{exception_score}
          matched. These are separate from positive detection scores.</p></div>
        </details>"""

    diag = batfish.get("diagnostics", {})
    parse_count = len(batfish.get("parse_results", []))
    batfish_note = (
        f"{provenance['parse_prefix']} {parse_count} configurations; "
        f"{diag.get('parse_warnings_count', 0)} parse warnings and "
        f"{diag.get('init_issues_count', 0)} initialization issues were recorded."
        if bf_ok
        else BATFISH_UNAVAILABLE_MESSAGE
    )
    provenance_text = (
        f'<p class="muted small">{_esc(provenance["html_header_note"])}</p>'
        if provenance["html_header_note"]
        else ""
    )
    governance_table = _table(
        ["Governance observation", "Records"],
        [[reason, count] for reason, count in gov.get("by_reason", {}).items()],
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Nexora — Synthetic Firewall Assessment</title>
<style>
:root {{ --bg:#101113; --surface:#18191c; --border:#292b30; --text:#f4f4f5;
  --muted:#a1a1aa; --accent:#4db49a; --warn:#d4a574;
  --font:"SF Mono","SFMono-Regular","Menlo","Consolas",monospace; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:13px/1.65 var(--font); }}
.wrap {{ max-width:1100px; margin:auto; padding:24px 22px 48px; }}
.banner {{ border:1px solid #536e65; background:#14241e; padding:11px 16px;
  border-radius:7px; color:#b9e2d5; margin-bottom:22px; }}
header {{ border-bottom:1px solid var(--border); padding:0 0 20px; margin-bottom:20px; }}
h1 {{ font-size:25px; letter-spacing:-.04em; font-weight:600; margin:0 0 8px; }}
h2 {{ font-size:14px; margin:0 0 14px; font-weight:600; }}
p {{ margin:0 0 12px; }} p:last-child {{ margin-bottom:0; }}
section {{ padding:23px; border:1px solid var(--border); background:var(--surface);
  border-radius:8px; margin:0 0 16px; }}
.pills {{ display:flex; flex-wrap:wrap; gap:8px; margin:12px 0; }}
.pill {{ border:1px solid var(--border); border-radius:5px; padding:4px 8px;
  color:var(--accent); font-size:11px; }}
.muted {{ color:var(--muted); }} .small {{ font-size:11px; }}
.kpis {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; margin:15px 0; }}
.kpi {{ border:1px solid var(--border); border-radius:6px; background:var(--bg); padding:14px; }}
.kpi strong {{ display:block; font-size:27px; font-weight:500; line-height:1.3; margin:6px 0; }}
.kpi span {{ color:var(--muted); font-size:11px; }}
.score-grid {{ display:grid; grid-template-columns:repeat(3,minmax(0,1fr));
  gap:12px; margin:10px 0 16px; }}
.score-grid strong {{ display:block; font-size:23px; color:var(--accent); }}
.score-grid span {{ display:block; font-size:11px; color:var(--muted); }}
a {{ color:var(--accent); text-underline-offset:3px; }}
details {{ border-top:1px solid var(--border); padding:13px 0 0; margin-top:13px; }}
summary {{ cursor:pointer; font-size:12px; color:var(--muted); }}
summary:hover {{ color:var(--text); }} .details-body {{ margin-top:12px; }}
.table-scroll {{ overflow-x:auto; }}
table {{ width:100%; border-collapse:collapse; font-size:11px; margin:10px 0; }}
caption {{ text-align:left; color:var(--muted); padding:0 0 10px; }}
th,td {{ text-align:left; vertical-align:top; border-bottom:1px solid var(--border);
  padding:9px 11px; font-variant-numeric:tabular-nums; min-width:65px; }}
th {{ color:var(--muted); font-weight:500; }}
pre {{ overflow-x:auto; background:var(--bg); padding:13px; border:1px solid var(--border);
  font:11px/1.55 var(--font); border-radius:6px; }}
code {{ font-family:var(--font); }}
ol {{ padding-left:20px; margin:0; }} li {{ padding-left:3px; margin-bottom:13px; }}
footer {{ color:var(--muted); text-align:center; font-size:11px; padding:9px; }}
@media(max-width:750px) {{ .kpis {{ grid-template-columns:repeat(2,minmax(0,1fr)); }}
  section {{ padding:17px; }} .wrap {{ padding:16px 12px; }} h1 {{ font-size:21px; }} }}
@media print {{ body {{ background:white; color:#161616; }}
  .banner,section,.kpi {{ background:white; }}
  .muted,summary,th,caption {{ color:#444; }} .wrap {{ max-width:none; padding:0; }}
  details:not([open]) .details-body {{ display:none; }} section {{ break-inside:avoid; }} }}
</style>
</head>
<body><main class="wrap">
<div class="banner"><strong>Synthetic demonstration.</strong> Nexora GmbH is fictional.
Priorities describe simulated scenarios; this report makes no claims about a real
organization.</div>
<header>
<h1>Nexora · Firewall policy assessment</h1>
<p class="muted">Dataset assessment date: {_esc(provenance["dataset_assessment_date"])} ·
Dataset: {_esc(report.get("dataset_id"))} · Read-only analysis</p>
<p class="muted small">Engine execution: {_esc(provenance["executed_at_display"])} ·
Report generated: {_esc(provenance["report_generated_at"])}</p>
<div class="pills"><span class="pill">{executed}/{len(coverage)} categories evaluated</span>
<span class="pill">{_esc(bf_label)}</span></div>
{provenance_text}
</header>
<section id="company-profile">
<h2>01 · The company and its data</h2>
<p>Nexora is a fictional enterprise with 5,000 employees in Dresden, Munich and Frankfurt.
Its dataset contains <strong>{inv["firewalls"]} firewalls, {inv["firewall_rules"]:,} rules,
{inv["network_zones"]} zones, {inv["applications"]} applications and {inv["assets"]}
assets</strong>.</p>
<p class="muted">The independent synthetic-data project supplies {inv["usage_records"]:,}
usage records over {inv["observation_days"]} days and {inv["change_requests"]:,} change cases
({inv["change_events"]:,} events). Expected outcomes are used only for the separate benchmark.</p>
</section>
<section id="results">
<h2>02 · Results, with counting units separated</h2>
<div class="kpis">
<div class="kpi">
<span>Rule/policy · confirmed</span>
<strong>{technical["confirmed"]:,}</strong>
<span>P01–P11 finding records</span>
</div>
<div class="kpi">
<span>Rule/policy · candidate</span>
<strong>{technical["candidate"]:,}</strong>
<span>Review required</span>
</div>
<div class="kpi">
<span>Governance · confirmed</span>
<strong>{governance["confirmed"]:,}</strong>
<span>P12 process/review records</span>
</div>
<div class="kpi">
<span>Unknown / exception</span>
<strong>{technical["unknown"]:,} / {technical["intentional_exception"]:,}</strong>
<span>Separate from confirmed defects</span>
</div>
</div>
<p><strong>{sum(technical.values()):,} rule/policy records</strong> and
<strong>{sum(governance.values()):,} governance records</strong> make
<strong>{distinct:,} distinct assessment records</strong>. One rule can appear in several
categories. These counts are records, not distinct defective rules.</p>
<p class="muted">{len(technical_ids):,} subject rules are referenced by P01–P11 and
{len(governance_ids):,} by P12; these groups overlap. The combined
{fsum["unique_affected_rules"]:,}-rule count includes governance review metadata.
It does not mean that {fsum["unique_affected_rules"]:,} rules have packet-filtering defects.</p>
<details><summary>Why governance dominates the result</summary><div class="details-body">
<p>The governance checks found {gov["total_violations"]:,} records, including
{unapproved:,} unapproved implementations out of {inv["change_requests"]:,} cases
({bypass_pct:.1f}%). The synthetic fixture gives most rules the same old review date, so many
cross the {gov.get("rule_review_interval_days", 180)}-day threshold together.
This is a property of the constructed dataset, not an estimate of real-company risk.</p>
{governance_table}
</div></details>
<details><summary>All twelve categories and contributing components</summary>
<div class="details-body">{category_table}</div></details>
<details><summary>Per-firewall counts and reconciliation</summary><div class="details-body">
{firewall_table}<p>{associations:,} firewall associations represent {distinct:,} distinct records.
{multi_firewall} record(s) involve more than one firewall and appear under each device.
Device totals are therefore <strong>not additive</strong>.</p></div></details>
<details><summary>Unique-rule register · one row per referenced rule</summary>
<div class="details-body">
<p>Each referenced rule is listed once, with its categories, record counts and evidence roles.
A policy subject and the rule effectively matching its witness can differ; supporting evidence
does not automatically make a rule defective.</p>
<p><a href="../enterprise/rule_summary.csv">Download the unique-rule CSV</a></p>
{unique_rule_table}</div></details>
</section>
<section id="methodology">
<h2>03 · How the assessment works</h2>
<p><strong>Batfish</strong> models ACL behavior and selected network paths.
<strong>Mangle, running in Go,</strong> derives metadata findings and proof trees.
<strong>Python and DuckDB</strong> validate inputs, aggregate telemetry and connect evidence to
policy. <strong>OPI</strong> analyzes change-process variants and timing; separate Python checks
produce P12 governance findings.</p>
<p class="muted">The components collaborate. They are isolated from benchmark ground truth,
not independent of one another. Batfish contributes to {_esc(", ".join(batfish_categories))};
collective coverage is {executed}/{len(coverage)} categories.</p>
<details><summary>{_esc(provenance["details_summary"])}</summary><div class="details-body">
<p>{_esc(batfish_note)} {_esc(provenance["context_note"])}</p>
{engine_table}<p class="muted">{_esc(runtime_note)}</p>
<p>Python supplies the business context: P07 flags broad-access review candidates;
P09 applies a low-to-high-trust zone baseline to modeled forwarding; P10 compares witness actions
in
firewalls associated with the same declared policy. A differing witness establishes a
specific inconsistency. Agreeing sampled flows do not prove whole-policy equivalence.</p>
<p>{_esc(provenance["p09_trace_label"])} exits the modeled network toward the Database zone.
It proves forwarding at that boundary, not delivery to a database host or service. The trust
baseline and P07 broad-access heuristic require validation against authoritative business
requirements.</p>
<p><a href="../../docs/policy-context-checks.md">Supplementary policy-check definitions</a></p>
<p>P10 evidence distinguishes the <strong>policy-linked rule</strong> from the
<strong>rule actually matched</strong>. An earlier rule may determine the effective action.</p>
{"".join(evidence_items)}
</div></details>
</section>
<section id="benchmark">
<h2>04 · Validation and its limits</h2>
{benchmark_html}
</section>
<section id="recommendations">
<h2>05 · Recommended review order for this simulation</h2>
<ol>
<li>
<strong>Validate unintended access first.</strong> Review the modeled Guest-to-Database forwarding
path,
opposing-action overlaps, cross-firewall policy disagreement and expired temporary access.
Use the effective matched rule, declared policy and witness together before proposing
changes.</li>
<li><strong>Address governance separately.</strong> Audit unapproved implementations and
schedule overdue reviews. OPI reports mean case throughput
{_esc(_fmt_days(opi["throughput_seconds"]["mean_seconds"]))}; process measurements are distinct
from rule-behavior findings.</li>
<li><strong>Verify dependencies before retiring rules.</strong>
{obsolete["rules_referencing_retired_applications_count"]} rules reference retired applications,
with {obsolete["retired_application_rules_total_observed_hits"]:,} historical hits in the
observation window. This calls for inventory and dependency review; it does not establish
post-retirement use or safe removal. Change risk must be assessed separately from finding
severity.</li>
<li><strong>Close telemetry gaps and review candidates.</strong> Zero recorded hits alone do
not justify deletion. Check failover, seasonal paths, shadowing and the observation period
before any change.</li>
</ol>
<details><summary>Model boundaries and supporting files</summary><div class="details-body">
<p>The model covers ordered stateless IPv4 ACLs. Stateful sessions, return traffic, NAT,
IPv6, object/service groups and automatic calendar expiry are outside this model.
No configuration changes were made. Human review and change control remain necessary.</p>
<p><a href="../enterprise/assessment.json">Machine-readable assessment</a> ·
<a href="../enterprise/findings.csv">All assessment records</a> ·
<a href="../enterprise/rule_summary.csv">Unique-rule register</a> ·
<a href="../enterprise/assessment.md">Technical report</a> ·
<a href="../reference/benchmark.json">Benchmark evidence</a></p>
</div></details>
</section>
<footer>Firewall Policy Intelligence · Synthetic proof of concept · Detailed evidence on
demand</footer>
</main></body></html>
"""


def write_html_report(
    report: dict[str, Any],
    output_path: Path | str,
    reference_benchmark: dict[str, Any] | None = None,
    *,
    report_generated_at: str | None = None,
) -> None:
    path = Path(output_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_html_report(
            report,
            reference_benchmark=reference_benchmark,
            report_generated_at=report_generated_at,
        ),
        encoding="utf-8",
        newline="\n",
    )
