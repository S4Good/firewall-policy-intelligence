"""Testable data preparation and minimalist Plotly builders for the FPI dashboard."""

from __future__ import annotations

import ipaddress
import json
import math
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE
from fpi.ingestion import DatasetBundle, load_dataset
from fpi.normalization import normalize_dataset

FONT_STACK = '"SF Mono", "SFMono-Regular", "Menlo", "Consolas", monospace'

BG_COLOR = "#101113"
SURFACE_COLOR = "#18191C"
BORDER_COLOR = "#292B30"
TEXT_PRIMARY = "#F4F4F5"
TEXT_SECONDARY = "#A1A1AA"
ACCENT_COLOR = "#4DB49A"
WARNING_COLOR = "#D4A574"
CONFIRMED_COLOR = "#E16B6B"
MUTED_COLOR = "#71717A"

STATUS_COLORS: dict[str, str] = {
    "confirmed": CONFIRMED_COLOR,
    "candidate": WARNING_COLOR,
    "unknown": MUTED_COLOR,
    "intentional_exception": ACCENT_COLOR,
    "no_finding": "#3F424A",
}

STATUS_PRIORITY: dict[str, int] = {
    "confirmed": 4,
    "candidate": 3,
    "unknown": 2,
    "intentional_exception": 1,
    "no_finding": 0,
}


def _base_layout(title: str = "", *, height: int = 300) -> dict[str, Any]:
    return {
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": SURFACE_COLOR,
        "font": {"color": TEXT_PRIMARY, "family": FONT_STACK, "size": 11},
        "title": {
            "text": title,
            "font": {"size": 12, "color": TEXT_PRIMARY, "family": FONT_STACK},
            "x": 0.0,
            "xanchor": "left",
            "pad": {"l": 4},
        },
        "margin": {"l": 44, "r": 16, "t": 38, "b": 40},
        "height": height,
        "hoverlabel": {
            "bgcolor": SURFACE_COLOR,
            "bordercolor": BORDER_COLOR,
            "font": {"family": FONT_STACK, "size": 11, "color": TEXT_PRIMARY},
        },
        "xaxis": {
            "gridcolor": BORDER_COLOR,
            "gridwidth": 1,
            "zeroline": False,
            "linecolor": BORDER_COLOR,
            "tickfont": {"size": 10, "color": TEXT_SECONDARY},
            "title_font": {"size": 10, "color": TEXT_SECONDARY},
        },
        "yaxis": {
            "gridcolor": BORDER_COLOR,
            "gridwidth": 1,
            "zeroline": False,
            "linecolor": BORDER_COLOR,
            "tickfont": {"size": 10, "color": TEXT_SECONDARY},
            "title_font": {"size": 10, "color": TEXT_SECONDARY},
        },
        "legend": {
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "right",
            "x": 1.0,
            "font": {"size": 10, "color": TEXT_SECONDARY},
            "bgcolor": "rgba(0,0,0,0)",
        },
    }


def load_json_report(path: Path | str) -> dict[str, Any]:
    report_path = Path(path).expanduser().resolve()
    return json.loads(report_path.read_text(encoding="utf-8"))


def load_operational_bundle(dataset_directory: Path | str) -> DatasetBundle:
    """Load and normalize operational dataset files only (never ground truth)."""
    return normalize_dataset(load_dataset(dataset_directory))


def _format_ports(start: Any, end: Any) -> str:
    if pd.isna(start) or pd.isna(end):
        return "any"
    s, e = int(start), int(end)
    return str(s) if s == e else f"{s}-{e}"


def prepare_rule_explorer_frame(
    bundle: DatasetBundle,
    findings: list[dict[str, Any]],
) -> pd.DataFrame:
    """Join rules with firewall, application, usage telemetry, and related finding summaries."""
    expected_days = int(bundle.manifest["observation_days"])
    usage = bundle.usage
    complete_mask = usage["telemetry_status"].astype(str).eq("complete")

    complete_days = (
        usage.assign(_c=complete_mask.astype(int))
        .groupby("rule_id", sort=False)["_c"]
        .sum()
        .to_dict()
    )
    total_hits = (
        usage.loc[complete_mask].groupby("rule_id", sort=False)["hits"].sum().to_dict()
        if complete_mask.any()
        else {}
    )

    findings_by_rule: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        for rule_id in finding.get("subject_ids", []):
            findings_by_rule.setdefault(str(rule_id), []).append(finding)

    fw_lookup = {str(row["firewall_id"]): row for row in bundle.firewalls.to_dict("records")}
    app_lookup = {
        str(row["application_id"]): row for row in bundle.applications.to_dict("records")
    }
    policy_lookup = {
        str(item["policy_id"]): item for item in bundle.policies.get("policies", [])
    }

    rows: list[dict[str, Any]] = []
    for row in bundle.rules.to_dict("records"):
        rule_id = str(row["rule_id"])
        fw_id = str(row["firewall_id"])
        app_id = str(row["application_id"])
        policy_id = str(row["security_policy_id"])
        fw_info = fw_lookup.get(fw_id, {})
        app_info = app_lookup.get(app_id, {})
        pol_info = policy_lookup.get(policy_id, {})

        obs_days = int(complete_days.get(rule_id, 0))
        hits = int(total_hits.get(rule_id, 0))
        if obs_days >= expected_days:
            tel_state = "complete"
        elif obs_days > 0:
            tel_state = "partial"
        else:
            tel_state = "missing"

        rel_findings = findings_by_rule.get(rule_id, [])
        rel_statuses = sorted(
            {str(item["status"]) for item in rel_findings},
            key=lambda s: -STATUS_PRIORITY.get(s, 0),
        )
        highest_status = rel_statuses[0] if rel_statuses else "no_finding"
        rel_categories = sorted({str(item["category_id"]) for item in rel_findings})

        rows.append(
            {
                "rule_id": rule_id,
                "firewall_id": fw_id,
                "firewall_name": str(fw_info.get("name", fw_id)),
                "firewall_location": str(fw_info.get("location", "")),
                "acl_id": str(row["acl_id"]),
                "direction": str(row["direction"]),
                "sequence_number": int(row["sequence_number"]),
                "source_cidr": str(row["source_cidr"]),
                "destination_cidr": str(row["destination_cidr"]),
                "protocol": str(row["protocol"]),
                "port_range": _format_ports(
                    row["destination_port_start"], row["destination_port_end"]
                ),
                "action": str(row["action"]),
                "enabled": bool(row["enabled"]),
                "temporary": bool(row["temporary"]),
                "expiration_date": (
                    row["expiration_date"].isoformat() if pd.notna(row["expiration_date"]) else ""
                ),
                "application_id": app_id,
                "application_name": str(app_info.get("name", app_id)),
                "application_status": str(app_info.get("status", "unknown")),
                "application_criticality": str(app_info.get("criticality", "")),
                "owner": str(row["owner"]),
                "created_date": (
                    row["created_date"].isoformat() if pd.notna(row["created_date"]) else ""
                ),
                "last_review_date": (
                    row["last_review_date"].isoformat() if pd.notna(row["last_review_date"]) else ""
                ),
                "business_justification": str(row["business_justification"]),
                "security_policy_id": policy_id,
                "security_policy_name": str(pol_info.get("name", "")),
                "observed_days": obs_days,
                "expected_days": expected_days,
                "telemetry_completeness_pct": round(
                    (obs_days / expected_days * 100.0) if expected_days else 0.0, 2
                ),
                "telemetry_state": tel_state,
                "total_hits": hits,
                "mean_daily_hits": round(hits / obs_days, 2) if obs_days else 0.0,
                "finding_count": len(rel_findings),
                "finding_ids": [str(item["finding_id"]) for item in rel_findings],
                "finding_category_list": rel_categories,
                "finding_categories": ", ".join(rel_categories),
                "highest_status": highest_status,
                "statuses": rel_statuses,
            }
        )
    return pd.DataFrame(rows)


def filter_rules_frame(
    rules_df: pd.DataFrame,
    *,
    search_query: str = "",
    firewalls: list[str] | None = None,
    categories: list[str] | None = None,
    directions: list[str] | None = None,
    actions: list[str] | None = None,
    protocols: list[str] | None = None,
    statuses: list[str] | None = None,
    telemetry_states: list[str] | None = None,
    temporary_only: bool = False,
) -> pd.DataFrame:
    df = rules_df
    if firewalls:
        df = df[df["firewall_id"].isin(firewalls)]
    if categories:
        cat_set = set(categories)
        df = df[df["finding_category_list"].apply(lambda cats: bool(set(cats) & cat_set))]
    if directions:
        df = df[df["direction"].isin(directions)]
    if actions:
        df = df[df["action"].isin(actions)]
    if protocols:
        df = df[df["protocol"].isin(protocols)]
    if statuses:
        df = df[df["highest_status"].isin(statuses)]
    if telemetry_states:
        df = df[df["telemetry_state"].isin(telemetry_states)]
    if temporary_only:
        df = df[df["temporary"]]
    if search_query.strip():
        needle = search_query.strip().lower()
        search_cols = [
            "rule_id",
            "firewall_id",
            "source_cidr",
            "destination_cidr",
            "port_range",
            "application_id",
            "application_name",
            "owner",
            "business_justification",
            "finding_categories",
        ]
        mask = pd.Series(False, index=df.index)
        for col in search_cols:
            if col in df.columns:
                mask = mask | df[col].astype(str).str.lower().str.contains(needle, regex=False)
        df = df[mask]
    return df.reset_index(drop=True)


def prepare_findings_frame(
    findings: list[dict[str, Any]],
    rule_actions: dict[str, str] | None = None,
) -> pd.DataFrame:
    """Prepare a compact, concise table for the Findings view (no long prose in table cells)."""
    rows = []
    for item in findings:
        subjects = [str(s) for s in item.get("subject_ids", [])]
        actions = (
            sorted({rule_actions[s] for s in subjects if s in rule_actions})
            if rule_actions
            else []
        )
        rows.append(
            {
                "ID": str(item.get("finding_id", "")),
                "Cat": str(item.get("category_id", "")),
                "Status": str(item.get("status", "")),
                "Severity": str(item.get("severity", "")),
                "Rules": ", ".join(subjects),
                "FW": ", ".join(str(f) for f in item.get("firewall_ids", [])),
                "Action": ", ".join(actions) if actions else "—",
                "Engine": str(item.get("source_engine", "")),
                "Proof": "yes" if item.get("proof") else "no",
            }
        )
    return pd.DataFrame(rows)


def filter_findings(
    findings: list[dict[str, Any]],
    *,
    categories: list[str] | None = None,
    statuses: list[str] | None = None,
    engines: list[str] | None = None,
    firewalls: list[str] | None = None,
    actions: list[str] | None = None,
    rule_actions: dict[str, str] | None = None,
    search_query: str = "",
) -> list[dict[str, Any]]:
    needle = search_query.strip().lower()
    action_set = set(actions) if actions else set()
    result: list[dict[str, Any]] = []
    for item in findings:
        if categories and str(item.get("category_id")) not in categories:
            continue
        if statuses and str(item.get("status")) not in statuses:
            continue
        if engines and str(item.get("source_engine")) not in engines:
            continue
        if firewalls:
            item_fws = {str(f) for f in item.get("firewall_ids", [])}
            if not (item_fws & set(firewalls)):
                continue
        if action_set and rule_actions:
            item_actions = {
                rule_actions[str(s)]
                for s in item.get("subject_ids", [])
                if str(s) in rule_actions
            }
            if not (item_actions & action_set):
                continue
        if needle:
            haystack = " ".join(
                [
                    str(item.get("finding_id", "")),
                    str(item.get("category_id", "")),
                    str(item.get("category_title", "")),
                    str(item.get("summary", "")),
                    " ".join(str(s) for s in item.get("subject_ids", [])),
                    " ".join(str(f) for f in item.get("firewall_ids", [])),
                ]
            ).lower()
            if needle not in haystack:
                continue
        result.append(item)
    return result


def build_engine_availability_table(
    report: dict[str, Any],
    live_batfish_status: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build normalized engine availability entries, never misrepresenting unexecuted analyses."""
    entries = [dict(item) for item in report["summary"]["engine_availability"]]
    if live_batfish_status is not None:
        for entry in entries:
            if entry["engine_id"] == "pybatfish":
                is_avail = live_batfish_status.get("status") == "available"
                entry["status"] = live_batfish_status.get("status", "unavailable")
                entry["display_status"] = (
                    "Available (live loopback check)"
                    if is_avail
                    else BATFISH_UNAVAILABLE_MESSAGE
                )
                entry["endpoint"] = live_batfish_status.get("endpoint")
                if not is_avail:
                    entry["analysis_status"] = "not_run"
    for entry in entries:
        if entry["engine_id"] == "pybatfish" and entry.get("status") != "available":
            entry["display_status"] = BATFISH_UNAVAILABLE_MESSAGE
    return entries


def prepare_declared_zone_flows(bundle: DatasetBundle) -> pd.DataFrame:
    """Map rule CIDRs to declared zones (configuration metadata only, not Batfish reachability)."""
    zone_networks = [
        (str(row["zone_id"]), ipaddress.ip_network(str(row["cidr"]), strict=True))
        for row in bundle.zones.to_dict("records")
    ]

    def resolve_zone(cidr: str) -> str:
        net = ipaddress.ip_network(cidr, strict=True)
        if str(net) == "0.0.0.0/0":
            return "ANY (0.0.0.0/0)"
        for zone_id, znet in zone_networks:
            if net.subnet_of(znet):
                return zone_id
        return "OTHER"

    records = []
    for row in bundle.rules.to_dict("records"):
        records.append(
            {
                "rule_id": str(row["rule_id"]),
                "firewall_id": str(row["firewall_id"]),
                "source_zone": resolve_zone(str(row["source_cidr"])),
                "destination_zone": resolve_zone(str(row["destination_cidr"])),
                "action": str(row["action"]),
                "protocol": str(row["protocol"]),
                "verification_basis": "declared_policy_configuration_only",
            }
        )
    return pd.DataFrame(records)


def prepare_change_lifecycle_frame(bundle: DatasetBundle) -> pd.DataFrame:
    """Summarize each change-request case from change_event_log.parquet."""
    rows: list[dict[str, Any]] = []
    ordered = bundle.events.sort_values(["case_id", "timestamp", "event_id"], kind="stable")
    for case_id, group in ordered.groupby("case_id", sort=True):
        activities = group["activity"].astype(str).tolist()
        start_ts = group["timestamp"].min()
        end_ts = group["timestamp"].max()
        duration_days = (end_ts - start_ts).total_seconds() / 86400.0
        rows.append(
            {
                "case_id": str(case_id),
                "firewall_id": str(group["firewall_id"].iloc[0]),
                "rule_id": str(group["rule_id"].iloc[0]),
                "event_count": len(group),
                "start_time": start_ts.strftime("%Y-%m-%d"),
                "end_time": end_ts.strftime("%Y-%m-%d"),
                "duration_days": round(duration_days, 2),
                "unapproved_implementation": "change_implemented_without_approval" in activities,
                "rework_occurred": "rework_requested" in activities,
                "activity_sequence": " -> ".join(activities),
            }
        )
    return pd.DataFrame(rows)


def findings_by_category_figure(findings: list[dict[str, Any]]) -> go.Figure:
    """Stacked linear-scale bar chart of findings by category and classification status."""
    statuses = [
        ("confirmed", "Confirmed"),
        ("candidate", "Candidate"),
        ("unknown", "Unknown"),
        ("intentional_exception", "Exception"),
    ]
    categories = sorted({str(item["category_id"]) for item in findings})
    fig = go.Figure()
    for status_key, label in statuses:
        y_vals = [
            sum(
                1
                for item in findings
                if str(item["category_id"]) == cat and str(item["status"]) == status_key
            )
            for cat in categories
        ]
        if any(y_vals):
            fig.add_bar(
                name=label,
                x=categories,
                y=y_vals,
                marker_color=STATUS_COLORS[status_key],
                hovertemplate="%{x} · " + label + ": %{y:,}<extra></extra>",
            )
    layout = _base_layout("Findings by category", height=290)
    layout["barmode"] = "stack"
    layout["xaxis"]["showgrid"] = False
    layout["yaxis"]["title"] = ""
    fig.update_layout(**layout)
    return fig


def assessment_coverage_figure(coverage_matrix: list[dict[str, Any]]) -> go.Figure:
    """Linear-scale overview of P01-P12 assessment coverage (Executed vs Partial vs Unavailable)."""
    state_specs = [
        ("executed", "Executed", ACCENT_COLOR),
        ("partially_executed_batfish_unavailable", "Partial", WARNING_COLOR),
        ("unavailable", "Unavailable", "#3F424A"),
        ("unsupported", "Unsupported", MUTED_COLOR),
    ]
    state_map = {key: (label, color) for key, label, color in state_specs}

    fig = go.Figure()
    for state_key, label, color in state_specs:
        cats = [c for c in coverage_matrix if c.get("execution_state") == state_key]
        if not cats:
            continue
        x_vals = [str(c["category_id"]) for c in cats]
        y_vals = [1 for _ in cats]
        hovers = [
            f"<b>{c['category_id']} · {c['title']}</b><br>"
            f"State: {state_map[state_key][0]}<br>"
            f"Engine: {c['engine']}<br>"
            + (
                f"Records: {c['finding_count']:,}"
                if c.get("finding_count") is not None
                else BATFISH_UNAVAILABLE_MESSAGE
            )
            for c in cats
        ]
        fig.add_bar(
            name=label,
            x=x_vals,
            y=y_vals,
            marker_color=color,
            marker_line={"color": BORDER_COLOR, "width": 1},
            hovertext=hovers,
            hoverinfo="text",
        )

    ordered_cats = [str(c["category_id"]) for c in coverage_matrix]
    layout = _base_layout("Assessment coverage (P01–P12)", height=290)
    layout["barmode"] = "stack"
    layout["xaxis"]["categoryorder"] = "array"
    layout["xaxis"]["categoryarray"] = ordered_cats
    layout["xaxis"]["showgrid"] = False
    layout["yaxis"]["showticklabels"] = False
    layout["yaxis"]["showgrid"] = False
    layout["yaxis"]["range"] = [0, 1.25]
    fig.update_layout(**layout)
    return fig


def findings_by_firewall_figure(by_firewall: list[dict[str, Any]]) -> go.Figure:
    labels = [str(item["firewall_id"]) for item in by_firewall]
    fig = go.Figure()
    for status_key, label in (
        ("confirmed", "Confirmed"),
        ("candidate", "Candidate"),
        ("unknown", "Unknown"),
        ("intentional_exception", "Exception"),
    ):
        vals = [int(item.get(status_key, 0)) for item in by_firewall]
        if any(vals):
            fig.add_bar(
                name=label,
                x=labels,
                y=vals,
                marker_color=STATUS_COLORS[status_key],
                hovertemplate="%{x} · " + label + ": %{y:,}<extra></extra>",
            )
    layout = _base_layout("Findings by firewall", height=280)
    layout["barmode"] = "stack"
    layout["xaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def engine_timings_figure(timings: dict[str, float]) -> go.Figure:
    items = [
        ("Batfish", float(timings.get("batfish_seconds", 0.0)), ACCENT_COLOR),
        ("Mangle", float(timings.get("mangle_seconds", 0.0)), "#6BA89B"),
        ("Governance", float(timings.get("custom_governance_seconds", 0.0)), WARNING_COLOR),
        ("DuckDB", float(timings.get("duckdb_telemetry_seconds", 0.0)), "#84A9AC"),
        ("OPI", float(timings.get("opi_seconds", 0.0)), MUTED_COLOR),
        (
            "Ingest / Norm",
            float(timings.get("ingestion_seconds", 0.0))
            + float(timings.get("validation_seconds", 0.0))
            + float(timings.get("normalization_seconds", 0.0)),
            TEXT_SECONDARY,
        ),
    ]
    fig = go.Figure(
        go.Bar(
            x=[val for _, val, _ in items],
            y=[label for label, _, _ in items],
            orientation="h",
            marker_color=[color for _, _, color in items],
            text=[f"{val:.3f}s" for _, val, _ in items],
            textposition="outside",
            textfont={"size": 10, "color": TEXT_SECONDARY},
            hovertemplate="%{y}: %{x:.3f} s<extra></extra>",
        )
    )
    layout = _base_layout("Execution time (seconds)", height=240)
    layout["margin"] = {"l": 96, "r": 48, "t": 36, "b": 32}
    layout["yaxis"]["autorange"] = "reversed"
    layout["yaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def declared_topology_figure(
    topology: dict[str, Any],
    zones: pd.DataFrame,
    firewalls: pd.DataFrame,
    assets: pd.DataFrame,
) -> go.Figure:
    """Clean declared topology visualization with uniform node sizes and restrained palette."""
    zone_lookup = {str(r["zone_id"]): r for r in zones.to_dict("records")}
    fw_lookup = {str(r["firewall_id"]): r for r in firewalls.to_dict("records")}
    asset_counts = assets.groupby("zone_id").size().to_dict() if not assets.empty else {}

    fw_nodes = [n for n in topology.get("nodes", []) if n.get("node_type") == "firewall"]
    zone_nodes = [n for n in topology.get("nodes", []) if n.get("node_type") == "zone"]

    positions: dict[str, tuple[float, float]] = {}
    for idx, node in enumerate(fw_nodes):
        angle = 2 * math.pi * idx / max(len(fw_nodes), 1) - math.pi / 2
        positions[str(node["node_id"])] = (1.1 * math.cos(angle), 1.1 * math.sin(angle))
    for idx, node in enumerate(zone_nodes):
        angle = 2 * math.pi * idx / max(len(zone_nodes), 1) - math.pi / 2
        positions[str(node["node_id"])] = (2.35 * math.cos(angle), 2.35 * math.sin(angle))

    edge_x: list[float | None] = []
    edge_y: list[float | None] = []
    for link in topology.get("links", []):
        src = str(link["source_id"])
        dst = str(link["target_id"])
        if src in positions and dst in positions:
            x0, y0 = positions[src]
            x1, y1 = positions[dst]
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])

    node_size = 22
    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line={"width": 1.25, "color": BORDER_COLOR},
            hoverinfo="none",
            showlegend=False,
        )
    )

    fw_x, fw_y, fw_text, fw_hover = [], [], [], []
    for node in fw_nodes:
        nid = str(node["node_id"])
        x, y = positions[nid]
        info = fw_lookup.get(nid, {})
        fw_x.append(x)
        fw_y.append(y)
        fw_text.append(nid)
        fw_hover.append(
            f"<b>{nid} · {info.get('name', nid)}</b><br>"
            f"Location: {info.get('location', 'N/A')}<br>"
            f"Platform: {info.get('vendor', '')} {info.get('platform', '')}<br>"
            "Declared node (unverified reachability)"
        )
    fig.add_trace(
        go.Scatter(
            x=fw_x,
            y=fw_y,
            mode="markers+text",
            text=fw_text,
            textposition="bottom center",
            textfont={"size": 10, "color": TEXT_PRIMARY},
            hovertext=fw_hover,
            hoverinfo="text",
            marker={
                "size": node_size,
                "color": ACCENT_COLOR,
                "symbol": "square",
                "line": {"width": 1.5, "color": BG_COLOR},
            },
            name="Firewall",
        )
    )

    trust_colors = {"high": CONFIRMED_COLOR, "medium": WARNING_COLOR, "low": TEXT_SECONDARY}
    for trust_level in ("high", "medium", "low"):
        zx, zy, zt, zh = [], [], [], []
        for node in zone_nodes:
            nid = str(node["node_id"])
            info = zone_lookup.get(nid, {})
            if str(info.get("trust_level", "medium")).lower() != trust_level:
                continue
            x, y = positions[nid]
            zx.append(x)
            zy.append(y)
            zt.append(nid)
            zh.append(
                f"<b>{nid} ({info.get('name', nid)})</b><br>"
                f"CIDR: {info.get('cidr', 'N/A')}<br>"
                f"Trust: {trust_level}<br>"
                f"Assets: {int(asset_counts.get(nid, 0))}<br>"
                "Declared segment · Not verified by Batfish"
            )
        if zx:
            fig.add_trace(
                go.Scatter(
                    x=zx,
                    y=zy,
                    mode="markers+text",
                    text=zt,
                    textposition="top center",
                    textfont={"size": 10, "color": TEXT_SECONDARY},
                    hovertext=zh,
                    hoverinfo="text",
                    marker={
                        "size": node_size,
                        "color": trust_colors[trust_level],
                        "symbol": "circle",
                        "line": {"width": 1.5, "color": BG_COLOR},
                    },
                    name=f"{trust_level.title()} trust",
                )
            )

    layout = _base_layout(
        "Declared topology (metadata only · not verified reachability)", height=430
    )
    layout["margin"] = {"l": 20, "r": 20, "t": 44, "b": 20}
    layout["xaxis"] = {"showgrid": False, "zeroline": False, "showticklabels": False}
    layout["yaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "scaleanchor": "x",
    }
    fig.update_layout(**layout)
    return fig


def declared_zone_matrix_figure(zone_flows: pd.DataFrame) -> go.Figure:
    pivot = (
        zone_flows.pivot_table(
            index="source_zone",
            columns="destination_zone",
            values="rule_id",
            aggfunc="count",
            fill_value=0,
        )
        if not zone_flows.empty
        else pd.DataFrame()
    )
    fig = go.Figure(
        data=go.Heatmap(
            z=pivot.values,
            x=list(pivot.columns),
            y=list(pivot.index),
            colorscale=[[0.0, SURFACE_COLOR], [0.5, "#264640"], [1.0, ACCENT_COLOR]],
            showscale=False,
            text=pivot.values,
            texttemplate="%{text}",
            textfont={"family": FONT_STACK, "size": 10, "color": TEXT_PRIMARY},
            hovertemplate="Src: %{y}<br>Dst: %{x}<br>Configured rules: %{z}<extra></extra>",
        )
    )
    layout = _base_layout(
        "Configured rule counts by declared zone (not verified reachability)", height=380
    )
    layout["margin"] = {"l": 92, "r": 16, "t": 40, "b": 72}
    layout["xaxis"]["showgrid"] = False
    layout["yaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def opi_dfg_figure(opi_metrics: dict[str, Any]) -> go.Figure:
    """Minimalist Plotly directly-follows graph from genuine OPI discovery metrics."""
    dfg = opi_metrics.get("directly_follows", [])
    bn_lookup = {
        (b["source_activity"], b["target_activity"]): b
        for b in opi_metrics.get("bottlenecks", [])
    }

    default_coords: dict[str, tuple[float, float]] = {
        "request_submitted": (0.0, 0.5),
        "approved": (1.6, 0.9),
        "rework_requested": (1.6, 1.85),
        "resubmitted": (0.4, 1.85),
        "change_implemented": (3.2, 0.9),
        "change_implemented_without_approval": (1.8, -0.35),
        "review_completed": (4.6, 0.45),
    }
    activities = sorted({edge["source"] for edge in dfg} | {edge["target"] for edge in dfg})
    coords: dict[str, tuple[float, float]] = {}
    extra_idx = 0
    for act in activities:
        if act in default_coords:
            coords[act] = default_coords[act]
        else:
            coords[act] = (extra_idx * 1.2, -1.2)
            extra_idx += 1

    fig = go.Figure()
    annotations: list[dict[str, Any]] = []
    max_freq = max((int(edge["frequency"]) for edge in dfg), default=1) or 1

    for edge in dfg:
        src, dst, freq = edge["source"], edge["target"], int(edge["frequency"])
        x0, y0 = coords[src]
        x1, y1 = coords[dst]
        bn = bn_lookup.get((src, dst))
        mean_days = float(bn["mean_seconds"]) / 86400.0 if bn else 0.0
        is_bypass = "without_approval" in src or "without_approval" in dst
        edge_color = (
            CONFIRMED_COLOR
            if is_bypass
            else (WARNING_COLOR if mean_days > 5 else ACCENT_COLOR)
        )
        width = 1.2 + 3.2 * (freq / max_freq)

        mx, my = (x0 + x1) / 2.0, (y0 + y1) / 2.0
        if src == "resubmitted" and dst == "approved":
            my -= 0.14
        elif src == "approved" and dst == "rework_requested":
            mx += 0.14

        fig.add_trace(
            go.Scatter(
                x=[x0, mx, x1],
                y=[y0, my, y1],
                mode="lines",
                line={"width": width, "color": edge_color},
                hovertext=(
                    f"<b>{src} &rarr; {dst}</b><br>"
                    f"Frequency: {freq:,}<br>"
                    f"Mean: {mean_days:.2f} d"
                ),
                hoverinfo="text",
                showlegend=False,
            )
        )
        annotations.append(
            {
                "x": x1,
                "y": y1,
                "ax": mx,
                "ay": my,
                "xref": "x",
                "yref": "y",
                "axref": "x",
                "ayref": "y",
                "showarrow": True,
                "arrowhead": 2,
                "arrowsize": 1.1,
                "arrowwidth": 1.4,
                "arrowcolor": edge_color,
            }
        )
        annotations.append(
            {
                "x": mx,
                "y": my + 0.12,
                "text": f"{freq} · {mean_days:.1f}d",
                "showarrow": False,
                "font": {"size": 9.5, "color": TEXT_SECONDARY, "family": FONT_STACK},
                "bgcolor": SURFACE_COLOR,
            }
        )

    starts = set(opi_metrics.get("start_activities", {}))
    ends = set(opi_metrics.get("end_activities", {}))
    node_x, node_y, node_labels, node_colors, node_hover = [], [], [], [], []
    for act in activities:
        x, y = coords[act]
        node_x.append(x)
        node_y.append(y)
        node_labels.append(act.replace("_", "<br>"))
        if "without_approval" in act:
            color = CONFIRMED_COLOR
        elif act in starts or act in ends:
            color = ACCENT_COLOR
        else:
            color = MUTED_COLOR
        node_colors.append(color)
        role = (
            "Start activity"
            if act in starts
            else "End activity"
            if act in ends
            else "Intermediate"
        )
        node_hover.append(f"<b>{act}</b><br>{role}")

    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_labels,
            textposition="bottom center",
            textfont={"size": 10, "color": TEXT_PRIMARY},
            hovertext=node_hover,
            hoverinfo="text",
            marker={
                "size": 22,
                "color": node_colors,
                "line": {"width": 1.5, "color": BG_COLOR},
            },
            showlegend=False,
        )
    )

    layout = _base_layout("OPI directly-follows graph", height=390)
    layout["margin"] = {"l": 16, "r": 16, "t": 40, "b": 16}
    layout["annotations"] = annotations
    layout["xaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "range": [-0.6, 5.2],
    }
    layout["yaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "range": [-0.95, 2.3],
    }
    fig.update_layout(**layout)
    return fig


def opi_variants_figure(opi_metrics: dict[str, Any]) -> go.Figure:
    variants = opi_metrics.get("variants", [])
    labels = [f"V{i + 1}" for i in range(len(variants))]
    counts = [int(v["case_count"]) for v in variants]
    texts = [f"{v['case_count']} ({v['percentage']:.1f}%)" for v in variants]
    colors = [
        CONFIRMED_COLOR
        if "change_implemented_without_approval" in v["activities"]
        else ACCENT_COLOR
        for v in variants
    ]
    fig = go.Figure(
        go.Bar(
            x=counts,
            y=labels,
            orientation="h",
            marker_color=colors,
            text=texts,
            textposition="outside",
            textfont={"size": 10, "color": TEXT_SECONDARY},
            hovertext=[" -> ".join(v["activities"]) for v in variants],
            hovertemplate="%{hovertext}<br>Cases: %{x:,}<extra></extra>",
        )
    )
    layout = _base_layout("Process variants (OPI)", height=220)
    layout["margin"] = {"l": 36, "r": 76, "t": 36, "b": 32}
    layout["yaxis"]["autorange"] = "reversed"
    layout["yaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def opi_bottlenecks_figure(opi_metrics: dict[str, Any]) -> go.Figure:
    bottlenecks = opi_metrics.get("bottlenecks", [])
    labels = [f"{b['source_activity']} -> {b['target_activity']}" for b in bottlenecks]
    mean_d = [round(float(b["mean_seconds"]) / 86400.0, 2) for b in bottlenecks]
    p90_d = [round(float(b["p90_seconds"]) / 86400.0, 2) for b in bottlenecks]
    fig = go.Figure()
    fig.add_bar(name="Mean (d)", x=labels, y=mean_d, marker_color=ACCENT_COLOR)
    fig.add_bar(name="P90 (d)", x=labels, y=p90_d, marker_color=WARNING_COLOR)
    layout = _base_layout("Transition durations (days)", height=300)
    layout["barmode"] = "group"
    layout["xaxis"]["showgrid"] = False
    layout["xaxis"]["tickangle"] = -20
    layout["margin"] = {"l": 44, "r": 16, "t": 38, "b": 84}
    fig.update_layout(**layout)
    return fig


def change_throughput_histogram(lifecycle_df: pd.DataFrame) -> go.Figure:
    fig = go.Figure()
    if not lifecycle_df.empty:
        fig.add_histogram(
            x=lifecycle_df["duration_days"],
            nbinsx=25,
            marker_color=ACCENT_COLOR,
            name="Cases",
            hovertemplate="Duration: %{x:.1f} d<br>Cases: %{y:,}<extra></extra>",
        )
    layout = _base_layout("Case throughput distribution (days)", height=260)
    layout["xaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig
