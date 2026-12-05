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
from fpi.visualization.dashboard_data import (  # noqa: E402
    assessment_coverage_figure,
    build_engine_availability_table,
    change_throughput_histogram,
    declared_topology_figure,
    declared_zone_matrix_figure,
    engine_timings_figure,
    filter_findings,
    filter_rules_frame,
    findings_by_category_figure,
    findings_by_firewall_figure,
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
    rules_df = prepare_rule_explorer_frame(bundle, report["findings"])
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


def _render_engine_strip(
    report: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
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


def _page_overview(
    report: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    render_page_header(
        "Overview",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
    )

    summary = report["summary"]
    inv = summary["inventory"]
    fsum = summary["findings"]
    by_status = fsum["by_status"]
    telemetry = summary["usage_telemetry"]

    technical = Counter(f["status"] for f in report["findings"] if f["category_id"] != "P12")
    governance_count = sum(f["category_id"] == "P12" for f in report["findings"])

    # Separate rule/policy records from governance observations.
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Firewalls", f"{inv['firewalls']:,}")
    k2.metric("Rules", f"{inv['firewall_rules']:,}")
    k3.metric("Confirmed rule/policy findings", f"{technical['confirmed']:,}")
    k4.metric("Rule/policy candidates", f"{technical['candidate']:,}")
    st.caption(
        f"P12 governance: {governance_count:,} separate records. Counts describe records, "
        "not distinct defective rules. Categories can overlap on the same rule."
    )

    # Two primary charts side by side
    c1, c2 = st.columns(2)
    with c1:
        st.plotly_chart(
            findings_by_category_figure(
                [f for f in report["findings"] if f["category_id"] != "P12"]
            ),
            width="stretch",
            config=PLOTLY_CONFIG,
        )
    with c2:
        st.plotly_chart(
            assessment_coverage_figure(summary["assessment_coverage"]),
            width="stretch",
            config=PLOTLY_CONFIG,
        )

    # Compact engine status bar
    _render_engine_strip(report, live_batfish)

    # Progressive disclosure below the fold
    with st.expander("Secondary metrics", expanded=False):
        s1, s2, s3 = st.columns(3)
        s1.metric("Unknown cases", f"{by_status.get('unknown', 0):,}")
        s2.metric("Intentional exceptions", f"{by_status.get('intentional_exception', 0):,}")
        s3.metric("Unique subject rules (all categories)", f"{fsum['unique_affected_rules']:,}")
        st.caption(
            "This includes governance review metadata. It is not a count of filtering defects. "
            "The synthetic fixture assigns most rules the same old review date."
        )
        if fsum.get("rule_summary"):
            st.dataframe(pd.DataFrame(fsum["rule_summary"]), width="stretch", hide_index=True)
        s4, s5, s6 = st.columns(3)
        s4.metric("Telemetry completeness", f"{telemetry['record_completeness_pct']:.2f}%")
        s5.metric(
            "Retired-app rule candidates",
            f"{summary['obsolete_references']['rules_referencing_retired_applications_count']:,}",
        )
        s6.metric("Expired temporary rules", f"{summary['temporary_rules']['expired_count']:,}")

    with st.expander("Assessment scope & limitations", expanded=False):
        if _is_batfish_available(batfish):
            diag = batfish.get("diagnostics", {})
            bf_note = (
                f"- **Saved Batfish run:** Completed (`Batfish "
                f"{batfish.get('component_versions', {}).get('Batfish', '')}`): "
                f"{len(batfish.get('parse_results', []))} configs parsed, "
                f"{diag.get('init_issues_count', 0)} init issues, "
                f"{diag.get('parse_warnings_count', 0)} parse warnings, "
                f"{diag.get('layer3_edge_count', 0)} Layer 3 edges, "
                f"{diag.get('route_count', 0)} routes. "
                "Collective category coverage is shown separately.\n"
            )
        else:
            bf_note = (
                f"- **Batfish status:** `{BATFISH_UNAVAILABLE_MESSAGE}` Categories `P02`, `P03`, "
                "`P04`, `P05`, `P07` (broad-access check), `P09`, and `P10` were not executed. "
                "Zero findings in unexecuted categories is never evidence that an analysis "
                "passed.\n"
            )
        st.markdown(
            bf_note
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
                    "Loc": fw["location"],
                    "Rules": fw["total_rules"],
                    "Affected": fw["unique_affected_rules"],
                    "Total": fw["total_findings"],
                    "Conf": fw["confirmed"],
                    "Cand": fw["candidate"],
                    "Unk": fw["unknown"],
                    "Exc": fw["intentional_exception"],
                }
                for fw in fsum["by_firewall"]
            ]
        )
        st.dataframe(fw_df, width="stretch", hide_index=True)
        st.caption(
            "Per-firewall counts are not additive: a cross-firewall record appears under "
            "each involved device, while the global total counts it once."
        )


def _page_rules(
    report: dict[str, Any],
    ops: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    render_page_header(
        "Rules",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
    )

    rules_df: pd.DataFrame = ops["rules_df"]
    findings_by_id = {str(f["finding_id"]): f for f in report["findings"]}
    all_cats = sorted({str(f["category_id"]) for f in report["findings"]})

    # Compact primary filter row: search, firewall, category, status, action
    c1, c2, c3, c4, c5 = st.columns([2.2, 1.2, 1.2, 1.3, 1.1])
    search_q = c1.text_input("Search", placeholder="Rule ID, CIDR, owner, app")
    fw_sel = c2.multiselect("Firewall", sorted(rules_df["firewall_id"].unique().tolist()))
    cat_sel = c3.multiselect("Category", all_cats)
    status_sel = c4.multiselect(
        "Status",
        ["confirmed", "candidate", "unknown", "intentional_exception", "no_finding"],
    )
    action_sel = c5.multiselect("Action", sorted(rules_df["action"].unique().tolist()))

    with st.expander("Additional filters", expanded=False):
        a1, a2, a3, a4 = st.columns(4)
        proto_sel = a1.multiselect("Protocol", sorted(rules_df["protocol"].unique().tolist()))
        dir_sel = a2.multiselect("Direction", sorted(rules_df["direction"].unique().tolist()))
        tel_sel = a3.multiselect("Telemetry", ["complete", "partial", "missing"])
        temp_only = a4.checkbox("Temporary only", value=False)

    filtered = filter_rules_frame(
        rules_df,
        search_query=search_q,
        firewalls=fw_sel,
        categories=cat_sel,
        directions=dir_sel,
        actions=action_sel,
        protocols=proto_sel,
        statuses=status_sel,
        telemetry_states=tel_sel,
        temporary_only=temp_only,
    )

    st.caption(f"{len(filtered):,} / {len(rules_df):,} rules")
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
            "highest_status",
            "finding_categories",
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
            "highest_status": "Status",
            "finding_categories": "Cat",
        }
    )
    st.dataframe(compact, width="stretch", hide_index=True, height=340)

    if filtered.empty:
        return

    selected_id = st.selectbox("Inspect rule", filtered["rule_id"].tolist())
    row = filtered[filtered["rule_id"] == selected_id].iloc[0]

    d1, d2, d3 = st.columns(3)
    with d1:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Rule &amp; Match</div>'
            f"<div>{html.escape(row['rule_id'])} · {html.escape(row['firewall_id'])} "
            f"({html.escape(row['acl_id'])} / {html.escape(row['direction'])})</div>"
            f"<div>{html.escape(row['source_cidr'])} &rarr; "
            f"{html.escape(row['destination_cidr'])}</div>"
            f"<div>{html.escape(row['protocol'])} / {html.escape(row['port_range'])} · "
            f"{html.escape(row['action'])} · seq {int(row['sequence_number'])}</div>"
            "</div>",
            unsafe_allow_html=True,
        )
    with d2:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Usage Telemetry</div>'
            f"<div>State: {html.escape(row['telemetry_state'])} "
            f"({float(row['telemetry_completeness_pct']):.1f}%)</div>"
            f"<div>Observed: {int(row['observed_days'])} / {int(row['expected_days'])} days</div>"
            f"<div>Hits: {int(row['total_hits']):,} "
            f"({float(row['mean_daily_hits']):.1f} / day)</div>"
            "</div>",
            unsafe_allow_html=True,
        )
    with d3:
        st.markdown(
            '<div class="fpi-detail-box">'
            '<div class="fpi-kv-label">Business Context</div>'
            f"<div>App: {html.escape(row['application_id'])} "
            f"({html.escape(row['application_name'])}, "
            f"{html.escape(row['application_status'])})</div>"
            f"<div>Owner: {html.escape(row['owner'] or 'missing')} · "
            f"Reviewed: {html.escape(row['last_review_date'] or 'none')}</div>"
            f"<div>Temp: {bool(row['temporary'])}"
            + (f" (exp {html.escape(row['expiration_date'])})" if row["expiration_date"] else "")
            + "</div>"
            "</div>",
            unsafe_allow_html=True,
        )

    if row["business_justification"]:
        st.caption(f"Justification: {row['business_justification']}")

    related_ids = row["finding_ids"]
    if not related_ids:
        st.caption(
            f"No findings from executed engines. Packet-space checks: {BATFISH_UNAVAILABLE_MESSAGE}"
        )
    else:
        for fid in related_ids:
            finding = findings_by_id.get(fid)
            if not finding:
                continue
            with st.expander(
                f"{finding['finding_id']} · {finding['category_id']} · "
                f"{finding['status']} · {finding['source_engine']}"
            ):
                st.markdown(f"**Summary:** {finding['summary']}")
                st.markdown(f"**Review:** {finding.get('recommended_review', '')}")
                st.markdown(f"**Verification:** {finding.get('verification_requirements', '')}")
                st.json(finding.get("evidence", []))
                if finding.get("proof"):
                    st.code(finding["proof"].rstrip(), language="text")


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
    )

    findings = report["findings"]
    all_cats = sorted({str(f["category_id"]) for f in findings})
    all_statuses = ["confirmed", "candidate", "unknown", "intentional_exception"]
    all_fws = sorted({str(fw) for f in findings for fw in f.get("firewall_ids", [])})
    all_actions = sorted(set(rule_actions.values())) if rule_actions else []
    all_engines = sorted({str(f["source_engine"]) for f in findings})

    c1, c2, c3, c4, c5 = st.columns([2.1, 1.1, 1.1, 1.3, 1.1])
    search_q = c1.text_input("Search", placeholder="Finding ID, rule ID, reason")
    fw_sel = c2.multiselect("Firewall", all_fws)
    cat_sel = c3.multiselect("Category", all_cats)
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

    st.caption(f"{len(filtered):,} / {len(findings):,} findings")
    if not filtered:
        st.caption("No matching findings.")
        return

    frame = prepare_findings_frame(filtered, rule_actions=rule_actions)
    st.dataframe(frame, width="stretch", hide_index=True, height=340)

    selected_id = st.selectbox("Inspect finding", frame["ID"].tolist())
    selected = next(item for item in filtered if item["finding_id"] == selected_id)

    st_cls = {
        "confirmed": "fpi-status-confirmed",
        "candidate": "fpi-status-candidate",
        "unknown": "fpi-status-unknown",
        "intentional_exception": "fpi-status-exception",
    }.get(str(selected["status"]), "")

    cat_title = html.escape(str(selected.get("category_title", "")))
    st.markdown(
        '<div class="fpi-detail-box">'
        f"<div><strong>{html.escape(selected['finding_id'])}</strong> · "
        f"{html.escape(selected['category_id'])} ({cat_title}) · "
        f'<span class="{st_cls}">{html.escape(selected["status"])}</span></div>'
        f"<div>Rules: {html.escape(', '.join(selected.get('subject_ids', [])))} · "
        f"FW: {html.escape(', '.join(selected.get('firewall_ids', [])) or 'N/A')} · "
        f"Engine: {html.escape(selected['source_engine'])} · "
        f"Severity: {html.escape(selected['severity'])} · "
        f"Confidence: {float(selected['confidence']):.2f}</div>"
        f'<div style="margin-top:0.45rem;">{html.escape(selected["summary"])}</div>'
        "</div>",
        unsafe_allow_html=True,
    )

    with st.expander("Recommended human review & verification requirements", expanded=True):
        st.markdown(f"**Review:** {selected.get('recommended_review', '')}")
        st.markdown(f"**Verification:** {selected.get('verification_requirements', '')}")

    with st.expander("Evidence & Mangle proof", expanded=bool(selected.get("proof"))):
        if selected.get("proof"):
            st.caption("Genuine Mangle derivation proof (codeberg.org/TauCeti/mangle-go)")
            st.code(selected["proof"].rstrip(), language="text")
        st.caption("Extensional / structured evidence")
        st.json(selected.get("evidence", []))


def _page_network(
    report: dict[str, Any],
    ops: dict[str, Any],
    live_batfish: dict[str, Any] | None,
) -> None:
    batfish = report["batfish"]
    render_page_header(
        "Network",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
    )

    bf_ok = _is_batfish_available(batfish)
    if bf_ok:
        diag = batfish.get("diagnostics", {})
        st.caption(
            f"Declared topology shown alongside verified Batfish L3 model "
            f"({diag.get('interface_count', 0)} interfaces · "
            f"{diag.get('layer3_edge_count', 0)} L3 edges · "
            f"{diag.get('route_count', 0)} OSPF/connected routes)."
        )
    else:
        st.caption(
            f"Declared topology & configured policy only. Verified reachability: "
            f"{BATFISH_UNAVAILABLE_MESSAGE}"
        )

    st.plotly_chart(
        declared_topology_figure(ops["topology"], ops["zones"], ops["firewalls"], ops["assets"]),
        width="stretch",
        config=PLOTLY_CONFIG,
    )

    if bf_ok and report["batfish"].get("segmentation_checks"):
        with st.expander("Batfish modeled reachability & segmentation checks", expanded=True):
            st.dataframe(
                pd.DataFrame(report["batfish"]["segmentation_checks"]),
                width="stretch",
                hide_index=True,
            )
        if report["batfish"].get("cross_firewall_checks"):
            with st.expander("Batfish cross-firewall policy consistency checks", expanded=False):
                st.dataframe(
                    pd.DataFrame(report["batfish"]["cross_firewall_checks"]),
                    width="stretch",
                    hide_index=True,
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

    with st.expander("Declared zones & firewalls", expanded=False):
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

    with st.expander("Batfish snapshot readiness", expanded=False):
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
    )

    opi = report["engines"]["opi"]
    gov = report["engines"]["custom_governance"]
    gov_summary = report["summary"]["governance"]
    lifecycle_df: pd.DataFrame = ops["lifecycle_df"]

    tab_opi, tab_gov = st.tabs(["OPI process discovery", "Governance checks (custom)"])

    with tab_opi:
        tp = opi["throughput_seconds"]
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Cases", f"{opi['case_count']:,}")
        k2.metric("Mean throughput", f"{tp['mean_seconds'] / 86400.0:.2f} d")
        k3.metric("Median throughput", f"{tp['median_seconds'] / 86400.0:.2f} d")
        k4.metric(
            "P90 / Max",
            f"{tp['p90_seconds'] / 86400.0:.1f} / {tp['max_seconds'] / 86400.0:.0f} d",
        )

        st.plotly_chart(opi_dfg_figure(opi), width="stretch", config=PLOTLY_CONFIG)
        st.plotly_chart(opi_variants_figure(opi), width="stretch", config=PLOTLY_CONFIG)

        with st.expander("Potential bottleneck transitions", expanded=False):
            st.plotly_chart(opi_bottlenecks_figure(opi), width="stretch", config=PLOTLY_CONFIG)
            bn_df = pd.DataFrame(
                [
                    {
                        "Source": b["source_activity"],
                        "Target": b["target_activity"],
                        "Freq": b["frequency"],
                        "Mean (d)": round(float(b["mean_seconds"]) / 86400.0, 2),
                        "Median (d)": round(float(b["median_seconds"]) / 86400.0, 2),
                        "P90 (d)": round(float(b["p90_seconds"]) / 86400.0, 2),
                        "Max (d)": round(float(b["max_seconds"]) / 86400.0, 2),
                    }
                    for b in opi["bottlenecks"]
                ]
            )
            st.dataframe(bn_df, width="stretch", hide_index=True)

        with st.expander("Process variants table & throughput distribution", expanded=False):
            var_df = pd.DataFrame(
                [
                    {
                        "Var": f"V{idx}",
                        "Path": " -> ".join(v["activities"]),
                        "Cases": v["case_count"],
                        "Share (%)": round(float(v["percentage"]), 2),
                    }
                    for idx, v in enumerate(opi["variants"], start=1)
                ]
            )
            st.dataframe(var_df, width="stretch", hide_index=True)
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
                    }
                ),
                width="stretch",
                hide_index=True,
                height=280,
            )

    with tab_gov:
        st.caption(f"Origin: {gov.get('origin')} — reported separately from OPI metrics.")
        g1, g2, g3, g4 = st.columns(4)
        g1.metric("Violations", f"{gov_summary['total_violations']:,}")
        g2.metric("Unique rules", f"{gov_summary['unique_rules_with_violations']:,}")
        g3.metric("Review SLA", f"{gov_summary['review_sla_days']} d")
        g4.metric("Review interval", f"{gov_summary['rule_review_interval_days']} d")

        reason_df = pd.DataFrame(
            [
                {"Reason": reason, "Count": count}
                for reason, count in gov_summary["by_reason"].items()
            ]
        )
        st.dataframe(reason_df, width="stretch", hide_index=True)

        with st.expander("Detailed governance violations", expanded=False):
            sel_reasons = st.multiselect("Reason", sorted(gov_summary["by_reason"].keys()))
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
    render_page_header(
        "Methodology",
        dataset_id=str(report.get("dataset_id", "")),
        assessment_date=str(report.get("assessment_date", "")),
        batfish_available=_is_batfish_available(batfish),
    )

    st.caption(
        "Detection engines consume operational inputs only and never read ground truth. "
        "Reference benchmark scores evaluate controlled fixtures and do not measure accuracy "
        "on unlabeled enterprise records."
    )

    if ref_benchmark_doc and "benchmark" in ref_benchmark_doc:
        bench = ref_benchmark_doc["benchmark"]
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
                    "Conf": "Not assessed" if unavail else str(item["confirmed"]),
                    "Cand": "Not assessed" if unavail else str(item["candidate"]),
                    "Unk": "Not assessed" if unavail else str(item["unknown"]),
                    "Exc": "Not assessed" if unavail else str(item["intentional_exception"]),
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
                        "Status": e.get("display_status") or e["status"],
                        "Analysis": e["analysis_status"],
                        "Seconds": e.get("execution_time_seconds"),
                    }
                    for e in eng_rows
                ]
            ),
            width="stretch",
            hide_index=True,
        )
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
            "- **Saved-run status:** Component execution is reported from the assessment file; "
            "a live connectivity check does not rerun or invalidate stored evidence.\n"
            "- **Policy context:** P07 uses a broad-access heuristic, P09 a trust-level "
            "baseline, and P10 shared-policy witness comparisons. Authoritative business "
            "intent and exhaustive policy equivalence require additional validation.\n"
            "- **Boundary reachability:** P09's saved witness exits the modeled network toward "
            "Database; it does not prove host or service delivery.\n"
            "- **Unsupported semantics:** Stateful inspection, IPv6, NAT, "
            "object/service groups, time-based ACL activation, and "
            "automatic firewall modifications are out of scope."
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

    with st.sidebar:
        st.markdown(
            '<div class="fpi-brand">FPI<span class="fpi-brand-sub">'
            "Firewall Policy Intelligence</span></div>",
            unsafe_allow_html=True,
        )
        page = st.radio("Navigation", PAGES, index=0, label_visibility="collapsed")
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
            + ". Saved assessment results remain separate from this connectivity check."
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
