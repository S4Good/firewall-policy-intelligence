"""Firewall Policy Intelligence — Minimalist Enterprise Cybersecurity Dashboard."""

from __future__ import annotations

import html
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

DASHBOARD_DIR = Path(__file__).resolve().parent
REPO_ROOT = DASHBOARD_DIR.parent
SRC_PATH = REPO_ROOT / "src"
for candidate_path in (str(SRC_PATH), str(DASHBOARD_DIR)):
    if candidate_path not in sys.path:
        sys.path.insert(0, candidate_path)

from theme import inject_theme, render_page_header  # noqa: E402

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE, check_backend  # noqa: E402
from fpi.reporting.provenance import resolve_execution_provenance  # noqa: E402
from fpi.visualization.dashboard_data import (  # noqa: E402
    CATEGORY_BUSINESS_IMPACT,
    build_engine_availability_table,
    category_display_name,
    change_throughput_histogram,
    classify_evidence_label,
    declared_topology_figure,
    declared_zone_matrix_figure,
    describe_classification_basis,
    describe_process_variant,
    engine_timings_figure,
    filter_findings,
    filter_rules_frame,
    findings_by_category_figure,
    findings_by_firewall_figure,
    format_activity_name,
    load_json_report,
    load_operational_bundle,
    opi_bottlenecks_figure,
    opi_dfg_figure,
    opi_variants_figure,
    prepare_change_lifecycle_frame,
    prepare_declared_zone_flows,
    prepare_findings_frame,
    prepare_rule_explorer_frame,
)

DEFAULT_ENTERPRISE_REPORT = Path(
    os.environ.get(
        "FPI_ENTERPRISE_REPORT",
        str(REPO_ROOT / "reports" / "enterprise" / "assessment.json"),
    )
)
DEFAULT_REFERENCE_BENCHMARK = Path(
    os.environ.get(
        "FPI_REFERENCE_BENCHMARK",
        str(REPO_ROOT / "reports" / "reference" / "benchmark.json"),
    )
)

PAGES = [
    "Overview",
    "Rules",
    "Findings",
    "Network",
    "Processes",
    "Methodology",
]

PLOTLY_CONFIG = {"displayModeBar": False, "responsive": True}


@st.cache_data(show_spinner=False)
def _cached_report(path_str: str) -> dict[str, Any]:
    return load_json_report(path_str)


@st.cache_data(show_spinner=False)
def _cached_operational_frames(
    dataset_dir: str,
    report_path_str: str,
) -> dict[str, Any]:
    report = load_json_report(report_path_str)
    bundle = load_operational_bundle(dataset_dir)
    rule_summary = report.get("summary", {}).get("findings", {}).get("rule_summary")
    rules_df = prepare_rule_explorer_frame(bundle, report["findings"], rule_summary=rule_summary)
    zone_flows = prepare_declared_zone_flows(bundle)
    lifecycle_df = prepare_change_lifecycle_frame(bundle)
    rule_actions = dict(
        zip(
            rules_df["rule_id"].astype(str),
            rules_df["action"].astype(str),
            strict=True,
        )
    )
    return {
        "firewalls": bundle.firewalls,
        "zones": bundle.zones,
        "topology": bundle.topology,
        "assets": bundle.assets,
        "applications": bundle.applications,
        "policies": bundle.policies,
        "rules_df": rules_df,
        "rule_actions": rule_actions,
        "zone_flows": zone_flows,
        "lifecycle_df": lifecycle_df,
        "events": bundle.events,
    }


def _is_batfish_available(batfish: dict[str, Any]) -> bool:
    return batfish.get("status") == "available" and batfish.get("analysis_status") in {
        "parsed",
        "available",
    }


def _status_css_class(status: str) -> str:
    return {
        "confirmed": "fpi-status-confirmed",
        "candidate": "fpi-status-candidate",
        "unknown": "fpi-status-unknown",
        "intentional_exception": "fpi-status-exception",
    }.get(status, "fpi-status-clear")


def _render_engine_strip(report: dict[str, Any]) -> None:
    rows = build_engine_availability_table(report)
    short_labels = {
        "pybatfish": "Batfish",
        "mangle-go": "Mangle",
        "duckdb": "DuckDB",
        "opi": "OPI",
        "fpi-custom-governance-check": "Governance",
    }
    cards: list[str] = []
    for entry in rows:
        eid = entry["engine_id"]
        label = short_labels.get(eid, entry["name"])
        status = str(entry.get("status", "unavailable"))
        if status == "available":
            dot_cls = "fpi-dot-ok"
            state_txt = str(entry.get("analysis_status", "completed"))
        else:
            dot_cls = "fpi-dot-warn"
            state_txt = "unavailable"
        runtime = entry.get("execution_time_seconds")
        rt_txt = f" · {float(runtime):.2f}s" if runtime is not None else ""
        ver = html.escape(str(entry.get("version", "")))
        cards.append(
            '<div class="fpi-engine-card">'
            f'<div class="fpi-engine-head"><span>{html.escape(label)}</span>'
            f'<span class="fpi-dot {dot_cls}"></span></div>'
            f'<div class="fpi-engine-meta">v{ver} · {html.escape(state_txt)}{rt_txt}</div>'
            "</div>"
        )
    st.markdown(f'<div class="fpi-engine-grid">{"".join(cards)}</div>', unsafe_allow_html=True)


def _render_compact_coverage_panel(coverage: list[dict[str, Any]]) -> None:
    """Compact P01-P12 indicator replacing redundant flat coverage bars."""
    executed_count = sum(1 for c in coverage if c.get("execution_state") == "executed")
    chips: list[str] = []
    for row in coverage:
        state = str(row.get("execution_state", "unavailable"))
        if state == "executed":
            dot_cls = "fpi-dot-ok"
            count_txt = f"{int(row.get('finding_count') or 0):,}"
        elif state == "partially_executed_batfish_unavailable":
            dot_cls = "fpi-dot-warn"
            count_txt = f"{int(row.get('finding_count') or 0):,}*"
        else:
            dot_cls = "fpi-dot-muted"
            count_txt = "N/A"
        cid = html.escape(str(row.get("category_id", "")))
        title = html.escape(str(row.get("title", "")))
        chips.append(
            '<div class="fpi-cov-chip">'
            '<div class="fpi-cov-left">'
            f'<span class="fpi-dot {dot_cls}"></span>'
            f'<span class="fpi-cov-id">{cid}</span>'
            f'<span class="fpi-cov-name">{title}</span>'
            "</div>"
            f'<span class="fpi-cov-count">{count_txt}</span>'
            "</div>"
        )
    st.markdown(
        '<div class="fpi-cov-panel">'
        '<div class="fpi-cov-header">'
        '<span class="fpi-cov-title">Assessment coverage (P01–P12)</span>'
        f'<span class="fpi-cov-badge">{executed_count}/{len(coverage)} evaluated</span>'
        "</div>"
        f'<div class="fpi-cov-grid">{"".join(chips)}</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def _page_overview(
    report: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    provenance = render_page_header(
        "Overview",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
        report=report,
    )

    summary = report["summary"]
    inv = summary["inventory"]
    fsum = summary["findings"]
    telemetry = summary["usage_telemetry"]
    gov = summary["governance"]
    coverage = summary["assessment_coverage"]

    technical = Counter(f["status"] for f in report["findings"] if f["category_id"] != "P12")
    governance = Counter(f["status"] for f in report["findings"] if f["category_id"] == "P12")
    tech_total = sum(technical.values())
    gov_total = sum(governance.values())
    tech_subject_rules = len(
        {
            str(rid)
            for f in report["findings"]
            if f["category_id"] != "P12"
            for rid in f["subject_ids"]
        }
    )
    gov_subject_rules = len(
        {
            str(rid)
            for f in report["findings"]
            if f["category_id"] == "P12"
            for rid in f["subject_ids"]
        }
    )
    executed_cats = sum(1 for c in coverage if c.get("execution_state") == "executed")
    unapproved_cases = gov.get("by_reason", {}).get(
        "Change log explicitly records implementation without approval.", 0
    )

    # Primary row (keeps contract labels for the first four KPIs)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Firewalls", f"{inv['firewalls']:,}")
    k2.metric("Rules", f"{inv['firewall_rules']:,}")
    k3.metric("Confirmed rule/policy findings", f"{technical['confirmed']:,}")
    k4.metric("Rule/policy candidates", f"{technical['candidate']:,}")

    # Secondary domain/status breakdown row — separates unknown, exceptions, and governance clearly
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Rule/policy unknown", f"{technical['unknown']:,}")
    m2.metric("Intentional exceptions", f"{technical['intentional_exception']:,}")
    m3.metric("P12 governance records", f"{gov_total:,}")
    m4.metric(
        "Distinct P01–P11 subject rules",
        f"{tech_subject_rules:,} / {inv['firewall_rules']:,}",
    )

    # Concise management-oriented summary
    st.markdown(
        '<div class="fpi-summary-card">'
        '<div class="fpi-summary-title">Executive Summary (Synthetic Scenario)</div>'
        f"<strong>{executed_cats}/{len(coverage)} problem categories</strong> were evaluated "
        f"across <strong>{inv['firewalls']} firewalls</strong> and "
        f"<strong>{inv['firewall_rules']:,} rules</strong>. Technical rule/policy analysis "
        f"(P01–P11) identified <strong>{tech_total:,} records</strong> "
        f"(<strong>{technical['confirmed']:,} confirmed</strong>, "
        f"<strong>{technical['candidate']:,} review candidates</strong>, "
        f"<strong>{technical['unknown']:,} telemetry-incomplete unknown</strong>, and "
        f"<strong>{technical['intentional_exception']:,} approved exceptions</strong>) spanning "
        f"<strong>{tech_subject_rules:,} distinct subject rules</strong>. Separately, "
        f"deterministic P12 governance checks recorded <strong>{gov_total:,} process/review "
        f"observations</strong> across <strong>{gov_subject_rules:,} rules</strong> "
        f"(including <strong>{unapproved_cases:,} unapproved implementations</strong> out of "
        f"{inv['change_requests']:,} change cases and widespread overdue reviews from the "
        "fixture's shared review date). Governance counts are distinct from packet-filtering "
        "defects."
        "</div>",
        unsafe_allow_html=True,
    )

    # Main visual row: findings chart + compact coverage indicator (no flat identical bars)
    c_chart, c_cov = st.columns([1.45, 1.0])
    with c_chart:
        st.plotly_chart(
            findings_by_category_figure(
                [f for f in report["findings"] if f["category_id"] != "P12"]
            ),
            width="stretch",
            config=PLOTLY_CONFIG,
        )
    with c_cov:
        _render_compact_coverage_panel(coverage)

    # Compact engine status bar from stored assessment
    _render_engine_strip(report)

    with st.expander("Secondary metrics & unique-rule register", expanded=False):
        s1, s2, s3, s4 = st.columns(4)
        s1.metric("Telemetry completeness", f"{telemetry['record_completeness_pct']:.2f}%")
        s2.metric(
            "Retired-app rule candidates",
            f"{summary['obsolete_references']['rules_referencing_retired_applications_count']:,}",
        )
        s3.metric("Expired temporary rules", f"{summary['temporary_rules']['expired_count']:,}")
        s4.metric("Unique referenced rules (all)", f"{fsum['unique_affected_rules']:,}")
        st.caption(
            "Combined unique-rule count includes P12 governance review metadata and is not a "
            "count of packet-filtering defects."
        )
        if fsum.get("rule_summary"):
            st.dataframe(pd.DataFrame(fsum["rule_summary"]), width="stretch", hide_index=True)

    with st.expander("Assessment scope, provenance & limitations", expanded=False):
        if provenance["batfish_ok"]:
            diag = batfish.get("diagnostics", {})
            bf_note = (
                f"- **Batfish ({provenance['batfish_label']}):** "
                f"`Batfish {batfish.get('component_versions', {}).get('Batfish', '')}` — "
                f"{len(batfish.get('parse_results', []))} configs parsed, "
                f"{diag.get('init_issues_count', 0)} init issues, "
                f"{diag.get('parse_warnings_count', 0)} parse warnings, "
                f"{diag.get('layer3_edge_count', 0)} Layer 3 edges, "
                f"{diag.get('route_count', 0)} routes.\n"
            )
        else:
            bf_note = (
                f"- **Batfish status:** `{BATFISH_UNAVAILABLE_MESSAGE}` Categories `P02`, `P03`, "
                "`P04`, `P05`, `P07` (broad-access check), `P09`, and `P10` were not executed. "
                "Zero findings in unexecuted categories is never evidence that an analysis "
                "passed.\n"
            )
        st.markdown(
            f"- **Stored report provenance:** `{provenance['mode']}` — "
            f"{provenance['mode_label']} (dataset date `{provenance['dataset_assessment_date']}`, "
            f"executed `{provenance['executed_at_display']}`, generated "
            f"`{provenance['report_generated_at']}`). Viewing this dashboard does not run "
            "engines.\n"
            + bf_note
            + "- **Synthetic enterprise disclosure:** Nexora GmbH is a fictional enterprise "
            "maintained in `synthetic-firewall-enterprise`. This assessment is strictly "
            "read-only and makes no accuracy claim for unlabeled enterprise records.\n"
            "- **Ground-truth isolation:** Detection engines consume operational files only; "
            "expected-findings files are never read during detection."
        )

    with st.expander("Firewall breakdown & execution timings", expanded=False):
        t1, t2 = st.columns(2)
        with t1:
            st.plotly_chart(
                findings_by_firewall_figure(fsum["by_firewall"]),
                width="stretch",
                config=PLOTLY_CONFIG,
            )
        with t2:
            st.plotly_chart(
                engine_timings_figure(report["execution_timings_seconds"]),
                width="stretch",
                config=PLOTLY_CONFIG,
            )
        fw_df = pd.DataFrame(
            [
                {
                    "FW": fw["firewall_id"],
                    "Name": fw["name"],
                    "Location": fw["location"],
                    "Rules": fw["total_rules"],
                    "Affected": fw["unique_affected_rules"],
                    "Total": fw["total_findings"],
                    "Confirmed": fw["confirmed"],
                    "Candidate": fw["candidate"],
                    "Unknown": fw["unknown"],
                    "Exception": fw["intentional_exception"],
                }
                for fw in fsum["by_firewall"]
            ]
        )
        st.dataframe(fw_df, width="stretch", hide_index=True)
        st.caption(
            "Per-firewall counts are not additive: cross-firewall records (such as P10) appear "
            "under each involved device, while the global total counts each record once."
        )


def _page_rules(
    report: dict[str, Any],
    ops: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    bf_ok = _is_batfish_available(batfish)
    render_page_header(
        "Rules",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=bf_ok,
        report=report,
    )

    rules_df: pd.DataFrame = ops["rules_df"]
    findings_by_id = {str(f["finding_id"]): f for f in report["findings"]}
    all_cats = sorted({str(f["category_id"]) for f in report["findings"]})
    cat_label_map = {category_display_name(c): c for c in all_cats}

    st.caption(
        "Technical rule/policy status (P01–P11) is shown separately from P12 governance status. "
        "Governance-only overdue reviews are never presented as confirmed technical defects."
    )

    c1, c2, c3, c4, c5 = st.columns([2.2, 1.1, 1.5, 1.4, 1.0])
    search_q = c1.text_input("Search", placeholder="Rule ID, CIDR, owner, app, role")
    fw_sel = c2.multiselect("Firewall", sorted(rules_df["firewall_id"].unique().tolist()))
    cat_labels_sel = c3.multiselect("Category", list(cat_label_map.keys()))
    cat_sel = [cat_label_map[lbl] for lbl in cat_labels_sel]
    tech_status_sel = c4.multiselect(
        "Technical status (P01–P11)",
        ["confirmed", "candidate", "unknown", "intentional_exception", "no_finding"],
    )
    action_sel = c5.multiselect("Action", sorted(rules_df["action"].unique().tolist()))

    with st.expander(
        "Additional filters (governance, evidence roles, protocol, telemetry)",
        expanded=False,
    ):
        a1, a2, a3, a4, a5 = st.columns([1.3, 1.3, 1.0, 1.0, 1.1])
        gov_status_sel = a1.multiselect("Governance status (P12)", ["confirmed", "no_finding"])
        role_sel = a2.multiselect("Evidence role", ["policy_subject", "effective_match", "subject"])
        proto_sel = a3.multiselect("Protocol", sorted(rules_df["protocol"].unique().tolist()))
        dir_sel = a4.multiselect("Direction", sorted(rules_df["direction"].unique().tolist()))
        tel_sel = a5.multiselect("Telemetry", ["complete", "partial", "missing"])
        temp_only = st.checkbox("Temporary rules only", value=False)

    filtered = filter_rules_frame(
        rules_df,
        search_query=search_q,
        firewalls=fw_sel,
        categories=cat_sel,
        directions=dir_sel,
        actions=action_sel,
        protocols=proto_sel,
        technical_statuses=tech_status_sel,
        governance_statuses=gov_status_sel,
        evidence_roles=role_sel,
        telemetry_states=tel_sel,
        temporary_only=temp_only,
    )

    tech_flagged = int((filtered["technical_status"] != "no_finding").sum())
    gov_flagged = int((filtered["governance_status"] != "no_finding").sum())
    st.caption(
        f"Showing {len(filtered):,} / {len(rules_df):,} rules · "
        f"{tech_flagged:,} with P01–P11 rule/policy records · "
        f"{gov_flagged:,} with P12 governance records"
    )
    compact = filtered[
        [
            "rule_id",
            "firewall_id",
            "sequence_number",
            "source_cidr",
            "destination_cidr",
            "protocol",
            "port_range",
            "action",
            "total_hits",
            "technical_status",
            "governance_status",
            "evidence_roles_str",
            "technical_categories",
        ]
    ].rename(
        columns={
            "rule_id": "Rule",
            "firewall_id": "FW",
            "sequence_number": "Seq",
            "source_cidr": "Source",
            "destination_cidr": "Destination",
            "protocol": "Proto",
            "port_range": "Port",
            "action": "Action",
            "total_hits": "Hits",
            "technical_status": "Tech status",
            "governance_status": "Gov status",
            "evidence_roles_str": "Evidence roles",
            "technical_categories": "Rule/policy categories",
        }
    )
    st.dataframe(compact, width="stretch", hide_index=True, height=360)

    if filtered.empty:
        return

    selected_id = st.selectbox("Inspect rule", filtered["rule_id"].tolist())
    row = filtered[filtered["rule_id"] == selected_id].iloc[0]

    tech_cls = _status_css_class(str(row["technical_status"]))
    gov_cls = _status_css_class(str(row["governance_status"]))
    d1, d2, d3 = st.columns(3)
    with d1:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Rule &amp; Match</div>'
            f'<div class="fpi-kv-row"><span class="fpi-mono"><strong>{html.escape(row["rule_id"])}'
            f'</strong></span> · <span class="fpi-mono">{html.escape(row["firewall_id"])}</span> '
            f'(<span class="fpi-mono">{html.escape(row["acl_id"])}</span> / '
            f'{html.escape(row["direction"])})</div>'
            f'<div class="fpi-kv-row fpi-mono">{html.escape(row["source_cidr"])} &rarr; '
            f'{html.escape(row["destination_cidr"])}</div>'
            f'<div class="fpi-kv-row fpi-mono">{html.escape(row["protocol"])} / '
            f'{html.escape(row["port_range"])} · {html.escape(row["action"])} · '
            f'seq {int(row["sequence_number"])}</div>'
            "</div>",
            unsafe_allow_html=True,
        )
    with d2:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Separated Status &amp; Roles</div>'
            f'<div class="fpi-kv-row">Rule/policy (P01–P11): '
            f'<span class="{tech_cls}">{html.escape(str(row["technical_status"]))}</span></div>'
            f'<div class="fpi-kv-row">Governance (P12): '
            f'<span class="{gov_cls}">{html.escape(str(row["governance_status"]))}</span></div>'
            f'<div class="fpi-kv-row">Evidence roles: '
            f'<span class="fpi-mono">{html.escape(str(row["evidence_roles_str"]))}</span></div>'
            f'<div class="fpi-kv-row">Telemetry: {html.escape(row["telemetry_state"])} '
            f'({float(row["telemetry_completeness_pct"]):.1f}%) · '
            f'<span class="fpi-mono">{int(row["total_hits"]):,}</span> hits</div>'
            "</div>",
            unsafe_allow_html=True,
        )
    with d3:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Business Context</div>'
            f'<div class="fpi-kv-row">Application: <span class="fpi-mono">'
            f'{html.escape(row["application_id"])}</span> '
            f'({html.escape(row["application_name"])}, '
            f'{html.escape(row["application_status"])})</div>'
            f'<div class="fpi-kv-row">Owner: {html.escape(row["owner"] or "missing")} · '
            f'Last review: <span class="fpi-mono">{html.escape(row["last_review_date"] or "none")}'
            "</span></div>"
            f'<div class="fpi-kv-row">Policy: <span class="fpi-mono">'
            f'{html.escape(row["security_policy_id"] or "none")}</span> · '
            f'Temporary: {bool(row["temporary"])}'
            + (
                f' (exp <span class="fpi-mono">{html.escape(row["expiration_date"])}</span>)'
                if row["expiration_date"]
                else ""
            )
            + "</div>"
            "</div>",
            unsafe_allow_html=True,
        )

    if row["business_justification"]:
        st.caption(f"Declared justification: {row['business_justification']}")

    all_related_ids = row["all_related_finding_ids"]
    roles_by_finding = row["roles_by_finding"] if isinstance(row["roles_by_finding"], dict) else {}
    tech_related = [
        findings_by_id[fid]
        for fid in all_related_ids
        if fid in findings_by_id and findings_by_id[fid]["category_id"] != "P12"
    ]
    gov_related = [
        findings_by_id[fid]
        for fid in all_related_ids
        if fid in findings_by_id and findings_by_id[fid]["category_id"] == "P12"
    ]

    st.markdown("### Rule & policy findings (P01–P11)")
    if not tech_related:
        if bf_ok:
            st.caption("No rule/policy findings (P01–P11) reference this rule.")
        else:
            st.caption(
                f"No P01/P06/P08/P11 findings for this rule. Packet-space checks: "
                f"{BATFISH_UNAVAILABLE_MESSAGE}"
            )
    else:
        for finding in tech_related:
            fid = str(finding["finding_id"])
            cat_label = category_display_name(str(finding["category_id"]))
            ev_label = classify_evidence_label(finding)
            rule_roles = roles_by_finding.get(fid, ["subject"])
            role_txt = ", ".join(rule_roles)
            with st.expander(
                f"{fid} · {cat_label} · {finding['status']} · role: {role_txt} · {ev_label}"
            ):
                if finding["category_id"] == "P10":
                    st.info(
                        f"P10 attribution — Policy-linked subjects: "
                        f"{', '.join(finding.get('subject_ids', []))} | "
                        f"Effective matched rules: "
                        f"{', '.join(finding.get('effective_rule_ids', []))}. "
                        f"This rule's role: `{role_txt}`. Supporting effective-match attribution "
                        "does not automatically classify a rule as defective."
                    )
                st.markdown(f"**Problem:** {finding['summary']}")
                impact = CATEGORY_BUSINESS_IMPACT.get(finding["category_id"], "")
                st.markdown(f"**Business impact:** {impact}")
                st.markdown(f"**Recommended review:** {finding.get('recommended_review', '')}")
                st.markdown(
                    f"**Verification:** {finding.get('verification_requirements', '')}"
                )
                if finding.get("proof"):
                    st.caption("Mangle derivation proof")
                    st.code(finding["proof"].rstrip(), language="text")
                st.caption(f"Structured evidence ({ev_label})")
                st.json(finding.get("evidence", []))

    st.markdown("### Governance records (P12 — separate from technical defects)")
    if not gov_related:
        st.caption("No P12 governance records reference this rule.")
    else:
        for finding in gov_related:
            fid = str(finding["finding_id"])
            with st.expander(f"{fid} · P12 · Governance failures · {finding['status']}"):
                st.markdown(f"**Observation:** {finding['summary']}")
                st.markdown(f"**Recommended review:** {finding.get('recommended_review', '')}")
                st.json(finding.get("evidence", []))


def _page_findings(
    report: dict[str, Any],
    rule_actions: dict[str, str] | None,
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    render_page_header(
        "Findings",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
        report=report,
    )

    all_findings = report["findings"]
    tech_count = sum(1 for f in all_findings if f["category_id"] != "P12")
    gov_count = sum(1 for f in all_findings if f["category_id"] == "P12")

    domain_options = [
        f"Rule & policy (P01–P11) · {tech_count:,}",
        f"Governance (P12) · {gov_count:,}",
        f"All records · {len(all_findings):,}",
    ]
    domain_choice = (
        st.segmented_control(
            "Finding domain",
            domain_options,
            default=domain_options[0],
            label_visibility="collapsed",
        )
        or domain_options[0]
    )
    if domain_choice.startswith("Rule & policy"):
        findings = [f for f in all_findings if f["category_id"] != "P12"]
    elif domain_choice.startswith("Governance"):
        findings = [f for f in all_findings if f["category_id"] == "P12"]
    else:
        findings = all_findings

    all_cats = sorted({str(f["category_id"]) for f in findings})
    cat_label_map = {category_display_name(c): c for c in all_cats}
    all_statuses = ["confirmed", "candidate", "unknown", "intentional_exception"]
    all_fws = sorted({str(fw) for f in findings for fw in f.get("firewall_ids", [])})
    all_actions = sorted(set(rule_actions.values())) if rule_actions else []
    all_engines = sorted({str(f["source_engine"]) for f in findings})

    c1, c2, c3, c4, c5 = st.columns([2.0, 1.1, 1.5, 1.3, 1.0])
    search_q = c1.text_input("Search", placeholder="Finding ID, rule ID, reason")
    fw_sel = c2.multiselect("Firewall", all_fws)
    cat_labels_sel = c3.multiselect("Category", list(cat_label_map.keys()))
    cat_sel = [cat_label_map[lbl] for lbl in cat_labels_sel]
    status_sel = c4.multiselect("Status", all_statuses)
    action_sel = c5.multiselect("Action", all_actions, disabled=not all_actions)

    with st.expander("Engine filter", expanded=False):
        engine_sel = st.multiselect("Detection engine", all_engines)

    filtered = filter_findings(
        findings,
        categories=cat_sel,
        statuses=status_sel,
        engines=engine_sel,
        firewalls=fw_sel,
        actions=action_sel,
        rule_actions=rule_actions,
        search_query=search_q,
    )

    status_rank = {"confirmed": 0, "candidate": 1, "unknown": 2, "intentional_exception": 3}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    filtered.sort(
        key=lambda f: (
            status_rank.get(str(f.get("status")), 9),
            sev_rank.get(str(f.get("severity")), 9),
            str(f.get("category_id", "")),
            str(f.get("finding_id", "")),
        )
    )

    st.caption(f"Showing {len(filtered):,} / {len(findings):,} records in selected domain")
    if not filtered:
        st.caption("No matching findings.")
        return

    frame = prepare_findings_frame(filtered, rule_actions=rule_actions)
    st.dataframe(frame, width="stretch", hide_index=True, height=340)

    selected_id = st.selectbox("Inspect finding", frame["ID"].tolist())
    selected = next(item for item in filtered if item["finding_id"] == selected_id)

    st_cls = _status_css_class(str(selected["status"]))
    cid = str(selected["category_id"])
    cat_label = category_display_name(cid)
    ev_label = classify_evidence_label(selected)
    basis_label = describe_classification_basis(selected)
    impact_text = CATEGORY_BUSINESS_IMPACT.get(cid, "")

    subjects_str = ", ".join(selected.get("subject_ids", []))
    effective_ids = selected.get("effective_rule_ids") or []
    eff_str = ", ".join(effective_ids)
    rule_line = (
        f'Policy-linked subjects: <span class="fpi-mono">{html.escape(subjects_str)}</span> · '
        f'Effective matched rules: <span class="fpi-mono">{html.escape(eff_str)}</span>'
        if effective_ids
        else f'Affected rules: <span class="fpi-mono">{html.escape(subjects_str)}</span>'
    )

    st.markdown(
        '<div class="fpi-detail-box">'
        f'<div class="fpi-kv-row"><span class="fpi-mono"><strong>'
        f'{html.escape(selected["finding_id"])}</strong></span> · '
        f'<strong>{html.escape(cat_label)}</strong> · '
        f'<span class="{st_cls}">{html.escape(selected["status"])}</span> · '
        f'<span class="fpi-badge">{html.escape(ev_label)}</span></div>'
        f'<div class="fpi-kv-row">{rule_line} · '
        f'Firewalls: <span class="fpi-mono">'
        f'{html.escape(", ".join(selected.get("firewall_ids", [])) or "N/A")}</span> · '
        f'Severity: <strong>{html.escape(selected["severity"])}</strong></div>'
        f'<div class="fpi-kv-row">Classification basis: {html.escape(basis_label)}</div>'
        "</div>",
        unsafe_allow_html=True,
    )

    # Prioritize human-readable description, business impact, recommended review, and verification
    p1, p2 = st.columns(2)
    with p1:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Problem Description &amp; Business Impact</div>'
            f'<div class="fpi-kv-row">{html.escape(selected["summary"])}</div>'
            + (
                f'<div class="fpi-kv-row" style="color:var(--fpi-text-muted);margin-top:0.45rem;">'
                f'<strong>Impact:</strong> {html.escape(impact_text)}</div>'
                if impact_text
                else ""
            )
            + "</div>",
            unsafe_allow_html=True,
        )
    with p2:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Recommended Human Review &amp; Verification</div>'
            f'<div class="fpi-kv-row"><strong>Review:</strong> '
            f'{html.escape(str(selected.get("recommended_review", "")))}</div>'
            f'<div class="fpi-kv-row" style="margin-top:0.45rem;"><strong>Verification:</strong> '
            f'{html.escape(str(selected.get("verification_requirements", "")))}</div>'
            "</div>",
            unsafe_allow_html=True,
        )

    # Keep raw technical evidence collapsed inside evidence-type-specific expanders
    if selected.get("proof"):
        with st.expander("Technical evidence & Mangle derivation proof", expanded=False):
            st.caption("Mangle derivation proof (codeberg.org/TauCeti/mangle-go)")
            st.code(selected["proof"].rstrip(), language="text")
            st.caption("Structured extensional facts")
            st.json(selected.get("evidence", []))
    else:
        with st.expander(f"Technical evidence ({ev_label})", expanded=False):
            st.caption(
                f"Evidence produced by `{selected['source_engine']}` ({ev_label}). "
                "Batfish and governance engines emit structured witnesses/records rather than "
                "Mangle Datalog proof trees."
            )
            st.json(selected.get("evidence", []))


def _page_network(
    report: dict[str, Any],
    ops: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    bf_ok = _is_batfish_available(batfish)
    render_page_header(
        "Network",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=bf_ok,
        report=report,
    )

    st.markdown("## 1. Declared Topology (Inventory Metadata)")
    st.caption(
        "Built from declared zones, firewalls, and topology links. This diagram represents "
        "inventory relationships only — it does not prove packet forwarding or host reachability."
    )
    st.plotly_chart(
        declared_topology_figure(ops["topology"], ops["zones"], ops["firewalls"], ops["assets"]),
        width="stretch",
        config=PLOTLY_CONFIG,
    )

    st.markdown("## 2. Verified Batfish L3 & ACL Model")
    if bf_ok:
        diag = batfish.get("diagnostics", {})
        n1, n2, n3, n4, n5 = st.columns(5)
        n1.metric("Configs parsed", f"{len(batfish.get('parse_results', [])):,}")
        n2.metric("Interfaces", f"{diag.get('interface_count', 0):,}")
        n3.metric("L3 edges", f"{diag.get('layer3_edge_count', 0):,}")
        n4.metric("OSPF / connected routes", f"{diag.get('route_count', 0):,}")
        n5.metric(
            "Init issues / warnings",
            f"{diag.get('init_issues_count', 0)} / {diag.get('parse_warnings_count', 0)}",
        )

        # Present modeled segmentation violations separately from blocked/approved paths
        seg_checks = batfish.get("segmentation_checks", [])
        violations = [c for c in seg_checks if c.get("status") == "violation_confirmed"]
        other_checks = [c for c in seg_checks if c.get("status") != "violation_confirmed"]

        st.markdown("### Modeled segmentation violations (P09)")
        if violations:
            for item in violations:
                st.markdown(
                    '<div class="fpi-summary-card fpi-summary-card-err">'
                    '<div class="fpi-summary-title">Modeled Boundary Violation (P09)</div>'
                    f'<strong>{html.escape(str(item.get("source_zone", "")))} &rarr; '
                    f'{html.escape(str(item.get("destination_zone", "")))}</strong> permitted by '
                    f'<span class="fpi-mono"><strong>'
                    f'{html.escape(str(item.get("permitting_rule_id", "")))}</strong></span> '
                    f'from <span class="fpi-mono">'
                    f'{html.escape(str(item.get("start_location", "")))}'
                    "</span>.<br>"
                    f'Witness flow: <span class="fpi-mono">'
                    f'{html.escape(str(item.get("witness_flow", "")))}</span><br>'
                    '<span style="color:var(--fpi-text-muted);font-size:0.84rem;">'
                    "Boundary qualification: Batfish reachability terminates with "
                    '<span class="fpi-mono">EXITS_NETWORK</span> toward the destination subnet. '
                    "This confirms modeled forwarding at the network boundary under the "
                    "low-to-high trust baseline — it does <strong>not</strong> verify live host "
                    "or service delivery.</span>"
                    "</div>",
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No unauthorized modeled low-to-high trust boundary violations recorded.")

        if other_checks:
            with st.expander("Verified blocked paths & approved requirements", expanded=True):
                st.dataframe(pd.DataFrame(other_checks), width="stretch", hide_index=True)

        cross_checks = batfish.get("cross_firewall_checks", [])
        if cross_checks:
            with st.expander("Cross-firewall policy consistency checks (P10)", expanded=False):
                st.caption(
                    "Compares effective actions on one shared test packet per policy-linked rule "
                    "pair. A differing witness proves an inconsistency; agreement on a sampled "
                    "packet does not prove complete ACL equivalence."
                )
                st.dataframe(pd.DataFrame(cross_checks), width="stretch", hide_index=True)
    else:
        st.warning(
            f"{BATFISH_UNAVAILABLE_MESSAGE} Verified routing, packet-space ACL filtering, and "
            "modeled boundary reachability were not evaluated."
        )

    with st.expander("Configured rule matrix by declared zone (not reachability)", expanded=False):
        st.caption(
            "Counts configured ACL rule CIDRs mapped to declared zones. "
            "Not a Batfish reachability or routing result."
        )
        st.plotly_chart(
            declared_zone_matrix_figure(ops["zone_flows"]),
            width="stretch",
            config=PLOTLY_CONFIG,
        )

    with st.expander("Declared zones & firewalls inventory", expanded=False):
        c1, c2 = st.columns(2)
        with c1:
            zone_counts = ops["assets"].groupby("zone_id").size().rename("assets")
            decom_counts = (
                ops["assets"][ops["assets"]["status"].astype(str).eq("decommissioned")]
                .groupby("zone_id")
                .size()
                .rename("decommissioned")
            )
            zones_view = (
                ops["zones"]
                .merge(zone_counts, on="zone_id", how="left")
                .merge(decom_counts, on="zone_id", how="left")
            )
            zones_view["assets"] = zones_view["assets"].fillna(0).astype(int)
            zones_view["decommissioned"] = zones_view["decommissioned"].fillna(0).astype(int)
            st.dataframe(
                zones_view[["zone_id", "cidr", "trust_level", "assets", "decommissioned"]],
                width="stretch",
                hide_index=True,
            )
        with c2:
            st.dataframe(
                ops["firewalls"][["firewall_id", "name", "location", "vendor", "platform"]],
                width="stretch",
                hide_index=True,
            )

    with st.expander("Batfish snapshot metadata", expanded=False):
        snap = report["batfish"].get("snapshot_validation") or {}
        st.json(
            {
                "backend_status": batfish.get("status"),
                "display_status": batfish.get("display_status", BATFISH_UNAVAILABLE_MESSAGE),
                "analysis_status": batfish.get("analysis_status"),
                "snapshot_verification_status": snap.get("verification_status", "unverified"),
                "exported_cfg_files": snap.get("config_file_count", 0),
                "interface_attachment": snap.get(
                    "interface_attachment", "not_modelled_or_exported"
                ),
                "omitted_rules_in_export": snap.get("unsupported_cases", []),
            }
        )

    with st.expander("Applications & assets inventory", expanded=False):
        t_app, t_asset = st.tabs(["Applications", "Assets"])
        with t_app:
            app_rules = ops["rules_df"].groupby("application_id").size().rename("rules")
            apps_view = ops["applications"].merge(app_rules, on="application_id", how="left")
            apps_view["rules"] = apps_view["rules"].fillna(0).astype(int)
            st.dataframe(
                apps_view[["application_id", "name", "owner", "criticality", "status", "rules"]],
                width="stretch",
                hide_index=True,
            )
        with t_asset:
            asset_status = st.multiselect(
                "Status", sorted(ops["assets"]["status"].unique().tolist())
            )
            assets_view = (
                ops["assets"][ops["assets"]["status"].isin(asset_status)]
                if asset_status
                else ops["assets"]
            )
            st.dataframe(
                assets_view[["asset_id", "zone_id", "cidr", "application_id", "status"]],
                width="stretch",
                hide_index=True,
            )


def _page_processes(
    report: dict[str, Any],
    ops: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    render_page_header(
        "Processes",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
        report=report,
    )

    opi = report["engines"]["opi"]
    gov = report["engines"]["custom_governance"]
    gov_summary = report["summary"]["governance"]
    lifecycle_df: pd.DataFrame = ops["lifecycle_df"]

    st.caption(
        "Open Process Intelligence (OPI) discovers change-request workflow paths, throughput, "
        "and transition bottlenecks from event logs. P12 governance violations are produced "
        "separately by deterministic FPI custom checks."
    )

    tab_opi, tab_gov = st.tabs(["OPI process discovery", "Governance checks (FPI custom)"])

    with tab_opi:
        tp = opi["throughput_seconds"]
        unapproved_count = int(lifecycle_df["unapproved_implementation"].sum())
        rework_count = int(lifecycle_df["rework_occurred"].sum())
        case_count = int(opi["case_count"])
        unapproved_pct = (100.0 * unapproved_count / case_count) if case_count else 0.0
        rework_pct = (100.0 * rework_count / case_count) if case_count else 0.0

        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Change cases", f"{case_count:,}")
        k2.metric("Unapproved implementations", f"{unapproved_count:,} ({unapproved_pct:.1f}%)")
        k3.metric("Rework cases", f"{rework_count:,} ({rework_pct:.1f}%)")
        k4.metric(
            "Mean / P90 throughput",
            f"{tp['mean_seconds'] / 86400.0:.1f} / {tp['p90_seconds'] / 86400.0:.1f} d",
        )

        # Highlight unapproved implementations and top post-implementation review bottlenecks
        top_bns = sorted(
            opi.get("bottlenecks", []),
            key=lambda b: float(b.get("mean_seconds", 0.0)),
            reverse=True,
        )[:2]
        bn_bullets = " · ".join(
            f"<strong>{html.escape(format_activity_name(b['source_activity']))} &rarr; "
            f"{html.escape(format_activity_name(b['target_activity']))}</strong>: "
            f"mean <span class=\"fpi-mono\">{float(b['mean_seconds']) / 86400.0:.2f} d</span>, "
            f"P90 <span class=\"fpi-mono\">{float(b['p90_seconds']) / 86400.0:.1f} d</span> "
            f"({int(b['frequency']):,} cases)"
            for b in top_bns
        )
        st.markdown(
            '<div class="fpi-summary-card fpi-summary-card-warn">'
            '<div class="fpi-summary-title">Key Process Risks &amp; Review Bottlenecks (OPI)</div>'
            f"<strong>{unapproved_count:,} of {case_count:,} cases "
            f"({unapproved_pct:.1f}%)</strong> "
            "bypassed approval and moved directly from submission to implementation "
            f"(median end-to-end throughput: "
            f"<span class=\"fpi-mono\">{tp['median_seconds'] / 86400.0:.1f} d</span>). "
            "Primary transition delays occur waiting for post-implementation review: "
            f"{bn_bullets}."
            "</div>",
            unsafe_allow_html=True,
        )

        st.plotly_chart(opi_dfg_figure(opi), width="stretch", config=PLOTLY_CONFIG)
        st.plotly_chart(opi_variants_figure(opi), width="stretch", config=PLOTLY_CONFIG)

        # Readable business variant descriptions built directly from actual observed paths
        var_df = pd.DataFrame(
            [
                {
                    "Variant": f"V{idx}",
                    "Workflow description": describe_process_variant(v["activities"])[0],
                    "Observed event path": describe_process_variant(v["activities"])[1],
                    "Cases": int(v["case_count"]),
                    "Share (%)": round(float(v["percentage"]), 1),
                }
                for idx, v in enumerate(opi["variants"], start=1)
            ]
        )
        st.dataframe(var_df, width="stretch", hide_index=True)

        st.plotly_chart(opi_bottlenecks_figure(opi), width="stretch", config=PLOTLY_CONFIG)

        with st.expander("Detailed transition timings & throughput distribution", expanded=False):
            bn_df = pd.DataFrame(
                [
                    {
                        "Transition": (
                            f"{format_activity_name(b['source_activity'])} → "
                            f"{format_activity_name(b['target_activity'])}"
                        ),
                        "Cases": int(b["frequency"]),
                        "Mean (d)": round(float(b["mean_seconds"]) / 86400.0, 2),
                        "Median (d)": round(float(b["median_seconds"]) / 86400.0, 2),
                        "P90 (d)": round(float(b["p90_seconds"]) / 86400.0, 2),
                        "Max (d)": round(float(b["max_seconds"]) / 86400.0, 2),
                    }
                    for b in opi["bottlenecks"]
                ]
            )
            st.dataframe(bn_df, width="stretch", hide_index=True)
            st.plotly_chart(
                change_throughput_histogram(lifecycle_df),
                width="stretch",
                config=PLOTLY_CONFIG,
            )

        with st.expander("Change-request lifecycle records", expanded=False):
            f1, f2 = st.columns(2)
            only_unapproved = f1.checkbox("Unapproved implementations only", value=False)
            only_rework = f2.checkbox("Rework cases only", value=False)
            lc_view = lifecycle_df
            if only_unapproved:
                lc_view = lc_view[lc_view["unapproved_implementation"]]
            if only_rework:
                lc_view = lc_view[lc_view["rework_occurred"]]
            st.dataframe(
                lc_view[
                    [
                        "case_id",
                        "firewall_id",
                        "rule_id",
                        "start_time",
                        "end_time",
                        "duration_days",
                        "unapproved_implementation",
                        "activity_sequence",
                    ]
                ].rename(
                    columns={
                        "case_id": "Case",
                        "firewall_id": "FW",
                        "rule_id": "Rule",
                        "start_time": "Start",
                        "end_time": "End",
                        "duration_days": "Days",
                        "unapproved_implementation": "Unapproved",
                        "activity_sequence": "Observed path",
                    }
                ),
                width="stretch",
                hide_index=True,
                height=300,
            )

    with tab_gov:
        st.markdown(
            '<div class="fpi-summary-card">'
            '<div class="fpi-summary-title">FPI Custom Governance Checks (Separate from OPI)</div>'
            f"Origin: <strong>{html.escape(str(gov.get('origin', '')))}</strong>. "
            "These deterministic policy checks evaluate approval compliance, review SLA, "
            "review-interval freshness, and mandatory metadata. They are reported separately "
            "from OPI process discovery metrics and from technical packet-filtering findings."
            "</div>",
            unsafe_allow_html=True,
        )
        g1, g2, g3, g4 = st.columns(4)
        g1.metric("Governance records", f"{gov_summary['total_violations']:,}")
        g2.metric("Unique rules", f"{gov_summary['unique_rules_with_violations']:,}")
        g3.metric("Review SLA", f"{gov_summary['review_sla_days']} d")
        g4.metric("Review interval", f"{gov_summary['rule_review_interval_days']} d")

        reason_df = pd.DataFrame(
            [
                {"Governance observation": reason, "Records": count}
                for reason, count in gov_summary["by_reason"].items()
            ]
        )
        st.dataframe(reason_df, width="stretch", hide_index=True)

        with st.expander("Detailed governance records", expanded=False):
            sel_reasons = st.multiselect("Observation", sorted(gov_summary["by_reason"].keys()))
            viol_rows = gov.get("violations", [])
            if sel_reasons:
                viol_rows = [v for v in viol_rows if v["reason"] in sel_reasons]
            st.dataframe(pd.DataFrame(viol_rows), width="stretch", hide_index=True, height=320)


def _page_methodology(
    report: dict[str, Any],
    ref_benchmark_doc: dict[str, Any] | None,
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    provenance = render_page_header(
        "Methodology",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
        report=report,
    )

    st.caption(
        "Detection engines consume operational inputs only and never read ground truth. "
        "Reference benchmark scores evaluate controlled fixtures and do not measure accuracy "
        "on unlabeled enterprise records."
    )

    if ref_benchmark_doc and "benchmark" in ref_benchmark_doc:
        bench = ref_benchmark_doc["benchmark"]
        bench_prov = resolve_execution_provenance(ref_benchmark_doc)
        positives = bench.get("positive_controls", [])
        strict = sum(
            c.get("strict_status_match", c["expected_status"] == c["detected_status"])
            for c in positives
        )
        detection = sum(
            c.get("detection_only_match", c["detected_status"] in {"confirmed", "candidate"})
            for c in positives
        )
        b1, b2, b3, b4 = st.columns(4)
        b1.metric("Exact classification", f"{strict}/{len(positives)}")
        b2.metric("Detection only", f"{detection}/{len(positives)}")
        b3.metric(
            "Status disagreements", bench.get("status_disagreement_count", detection - strict)
        )
        b4.metric("Negative collisions", len(bench["negative_case_collisions"]))
        st.caption(
            f"Benchmark provenance: {bench_prov['mode_label']} · "
            f"dataset date {bench_prov['dataset_assessment_date']} · "
            f"executed {bench_prov['executed_at_display']} · "
            f"generated {bench_prov['report_generated_at']}. "
            "Both metrics require the same category and rule set. Exact classification also "
            "requires the expected status; detection accepts confirmed or candidate. Scores "
            "cover annotated controls only and do not estimate all-rule precision or recall."
        )

        with st.expander("P06 & P08 classification discrepancies", expanded=True):
            for disc in bench.get("classification_discrepancies", []):
                st.markdown(
                    f"**{disc['category_id']}** (`{', '.join(disc['rule_ids'])}`) · "
                    f"truth: `{disc['ground_truth_status']}` · "
                    f"engine: `{disc['engine_status']}` · "
                    f"ground truth modified: `{disc['ground_truth_modified']}`"
                )
                st.caption(disc["rationale"])

        with st.expander("Reference positive & negative controls (P01–P12)", expanded=False):
            if bench.get("by_category"):
                cat_rows = []
                for item in bench["by_category"]:
                    pos_str = "; ".join(
                        f"{','.join(c['rule_ids'])} "
                        f"({c['expected_status']}->{c['detected_status']})"
                        for c in item["positive_cases"]
                    )
                    neg_str = "; ".join(
                        f"{','.join(c['rule_ids'])} "
                        f"({c['expected_status']}->{c['detected_status']})"
                        for c in item["negative_cases"]
                    )
                    cat_rows.append(
                        {
                            "Cat": item["category_id"],
                            "Title": item["title"],
                            "Positive": pos_str,
                            "Negative": neg_str,
                            "Negative-control collisions": item["false_positive_count"],
                            "Strict misses": sum(
                                not c.get(
                                    "strict_status_match",
                                    c["expected_status"] == c["detected_status"],
                                )
                                for c in item["positive_cases"]
                            ),
                            "Detection misses": sum(
                                not c.get(
                                    "detection_only_match",
                                    c["detected_status"] in {"confirmed", "candidate"},
                                )
                                for c in item["positive_cases"]
                            ),
                            "Engines": ", ".join(item["engines"]) or "—",
                        }
                    )
                st.dataframe(pd.DataFrame(cat_rows), width="stretch", hide_index=True)
            c_pos, c_neg = st.columns(2)
            with c_pos:
                st.caption("Positive controls")
                st.dataframe(
                    pd.DataFrame(bench.get("positive_controls", [])),
                    width="stretch",
                    hide_index=True,
                )
            with c_neg:
                st.caption("Negative controls")
                st.dataframe(
                    pd.DataFrame(bench.get("negative_controls", [])),
                    width="stretch",
                    hide_index=True,
                )
            st.caption(
                f"Unknown telemetry matched: {bench.get('unknown_matched_count', 0)} / "
                f"{bench.get('unknown_truth_count', 0)} · "
                f"Intentional exceptions: {bench['intentional_exception_detection_count']} / "
                f"{bench['intentional_exception_truth_count']}"
            )
    else:
        st.caption(
            "Reference benchmark JSON not found. Run scripts/assess.py with --benchmark "
            "--benchmark-output reports/reference/benchmark.json."
        )

    with st.expander("Complete assessment coverage matrix (P01–P12)", expanded=False):
        cov_rows = []
        for item in report["summary"]["assessment_coverage"]:
            unavail = item["finding_count"] is None
            cov_rows.append(
                {
                    "Cat": item["category_id"],
                    "Title": item["title"],
                    "State": item["execution_state"],
                    "Engine": item["engine"],
                    "Total": BATFISH_UNAVAILABLE_MESSAGE if unavail else str(item["finding_count"]),
                    "Confirmed": "Not assessed" if unavail else str(item["confirmed"]),
                    "Candidate": "Not assessed" if unavail else str(item["candidate"]),
                    "Unknown": "Not assessed" if unavail else str(item["unknown"]),
                    "Exception": "Not assessed" if unavail else str(item["intentional_exception"]),
                    "Detail": item["detail"],
                }
            )
        st.dataframe(pd.DataFrame(cov_rows), width="stretch", hide_index=True)

    with st.expander("Engine status & execution timings", expanded=False):
        eng_rows = build_engine_availability_table(report)
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Engine": e["name"],
                        "ID": e["engine_id"],
                        "Version": e["version"],
                        provenance["engine_table_status_header"]: (
                            e.get("display_status") or e["status"]
                        ),
                        "Analysis": e["analysis_status"],
                        "Seconds": e.get("execution_time_seconds"),
                    }
                    for e in eng_rows
                ]
            ),
            width="stretch",
            hide_index=True,
        )
        st.caption(provenance["timing_note"])
        st.plotly_chart(
            engine_timings_figure(report["execution_timings_seconds"]),
            width="stretch",
            config=PLOTLY_CONFIG,
        )

    with st.expander("Known limitations & model boundaries", expanded=False):
        st.markdown(
            "- **Synthetic dataset:** Nexora GmbH is a fictional enterprise maintained in the "
            "independent `synthetic-firewall-enterprise` repository.\n"
            "- **Unlabeled enterprise records:** No accuracy claim is made for unlabeled "
            "enterprise rules.\n"
            f"- **Stored-report viewing:** This dashboard reads stored assessment JSON "
            f"(`{provenance['mode']}`); opening the UI or checking Batfish connectivity does "
            "not execute analysis engines.\n"
            "- **Policy context:** P07 uses a broad-access heuristic, P09 a trust-level "
            "baseline, and P10 shared-policy witness comparisons. Authoritative business "
            "intent and exhaustive policy equivalence require additional validation.\n"
            "- **Boundary reachability:** P09's modeled trace terminates with `EXITS_NETWORK` "
            "toward the Database zone; it does not prove host or service delivery.\n"
            "- **Unsupported semantics:** Stateful inspection, return traffic, IPv6, NAT, "
            "object/service groups, time-based ACL activation, and automatic firewall "
            "modifications are out of scope."
        )


def _resolve_dataset_dir(report: dict[str, Any]) -> str:
    """Resolve operational dataset directory across Windows/macOS and relative paths."""
    env_dir = os.environ.get("FPI_DATASET_DIR", "").strip()
    if env_dir:
        return str(Path(env_dir).expanduser().resolve())
    raw_dir = str(report.get("input_directory", "")).strip()
    candidates: list[Path] = []
    if raw_dir:
        raw_path = Path(raw_dir)
        candidates.append(raw_path if raw_path.is_absolute() else (REPO_ROOT / raw_path).resolve())
    dataset_id = str(report.get("dataset_id", "")).strip()
    if dataset_id:
        candidates.append(
            (
                REPO_ROOT.parent
                / "synthetic-firewall-enterprise"
                / "data"
                / "synthetic"
                / dataset_id
            ).resolve()
        )
    for candidate in candidates:
        if candidate.is_dir() and (candidate / "firewall_rules.csv").is_file():
            return str(candidate)
    return str(candidates[0]) if candidates else ""


def main() -> None:
    st.set_page_config(
        page_title="Firewall Policy Intelligence",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_theme()

    qp_page = st.query_params.get("page", "")
    default_page_idx = PAGES.index(qp_page) if qp_page in PAGES else 0

    with st.sidebar:
        st.markdown(
            '<div class="fpi-brand">FPI<span class="fpi-brand-sub">'
            "Firewall Policy Intelligence</span></div>",
            unsafe_allow_html=True,
        )
        page = st.radio(
            "Navigation",
            PAGES,
            index=default_page_idx,
            label_visibility="collapsed",
        )
        st.markdown("<div style='height:0.5rem'></div>", unsafe_allow_html=True)
        with st.expander("Settings", expanded=False):
            report_path_str = st.text_input(
                "Assessment JSON",
                value=str(DEFAULT_ENTERPRISE_REPORT),
            )
            benchmark_path_str = st.text_input(
                "Benchmark JSON",
                value=str(DEFAULT_REFERENCE_BENCHMARK),
            )
            check_live_bf = st.button("Check local Batfish", width="stretch")

    report_path = Path(report_path_str)
    if not report_path.is_file():
        st.error(f"Assessment report not found: `{report_path}`.")
        return

    report = _cached_report(str(report_path.resolve()))
    live_batfish: dict[str, Any] | None = None
    if check_live_bf:
        with st.spinner("Checking localhost:9996..."):
            bf_status = check_backend()
            live_batfish = {
                **bf_status,
                "analysis_status": "not_run" if bf_status["status"] != "available" else "available",
                "display_status": (
                    "Available (live loopback check)"
                    if bf_status["status"] == "available"
                    else BATFISH_UNAVAILABLE_MESSAGE
                ),
            }

    if live_batfish is not None:
        st.caption(
            "Live Batfish connectivity: "
            + str(live_batfish["display_status"])
            + ". Stored assessment results remain separate from this connectivity check."
        )

    bench_path = Path(benchmark_path_str)
    ref_benchmark_doc = _cached_report(str(bench_path.resolve())) if bench_path.is_file() else None

    dataset_dir = _resolve_dataset_dir(report)
    dataset_path = Path(dataset_dir) if dataset_dir else None
    has_operational_files = bool(
        dataset_path and dataset_path.is_dir() and (dataset_path / "firewall_rules.csv").is_file()
    )
    ops: dict[str, Any] | None = None
    needs_ops = page in {"Rules", "Network", "Processes"}
    if needs_ops:
        if not has_operational_files:
            st.error(f"Operational dataset directory unavailable: `{dataset_dir}`.")
            return
        ops = _cached_operational_frames(dataset_dir, str(report_path.resolve()))
    elif page == "Findings" and has_operational_files:
        ops = _cached_operational_frames(dataset_dir, str(report_path.resolve()))

    if page == "Overview":
        _page_overview(report, live_batfish)
    elif page == "Rules" and ops is not None:
        _page_rules(report, ops, live_batfish)
    elif page == "Findings":
        _page_findings(report, ops["rule_actions"] if ops is not None else None, live_batfish)
    elif page == "Network" and ops is not None:
        _page_network(report, ops, live_batfish)
    elif page == "Processes" and ops is not None:
        _page_processes(report, ops, live_batfish)
    elif page == "Methodology":
        _page_methodology(report, ref_benchmark_doc, live_batfish)


if __name__ == "__main__":
    main()
