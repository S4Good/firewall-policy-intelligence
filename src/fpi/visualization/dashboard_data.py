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
from fpi.findings import PROBLEM_CATALOGUE
from fpi.ingestion import DatasetBundle, load_dataset
from fpi.normalization import normalize_dataset

FONT_STACK = '"SF Mono", "SFMono-Regular", "Menlo", "Consolas", monospace'

BG_COLOR = "#101113"
SURFACE_COLOR = "#18191C"
BORDER_COLOR = "#292B30"
EDGE_COLOR = "#525866"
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

CATEGORY_BUSINESS_IMPACT: dict[str, str] = {
    "P01": (
        "Duplicate rules inflate ACL complexity and risk partial updates where one copy is "
        "modified while an identical copy remains active."
    ),
    "P02": (
        "Redundant rules add maintenance overhead without changing effective packet filtering; "
        "verify failover or logging intent before removal."
    ),
    "P03": (
        "Fully shadowed rules can never match traffic because earlier lines intercept their "
        "entire packet space, masking intended controls or dead policy."
    ),
    "P04": (
        "Partially shadowed rules only enforce a subset of their declared scope because earlier "
        "lines intercept part of the traffic."
    ),
    "P05": (
        "Opposing permit/deny rules overlap on the same packet space, creating order-dependent "
        "enforcement that can diverge from operator intent."
    ),
    "P06": (
        "Unused-rule candidates may represent stale attack surface, or dormant failover/seasonal "
        "access. Incomplete telemetry is tracked separately as unknown."
    ),
    "P07": (
        "Broad or wildcard permits expand lateral-movement and exposure scope if not backed by "
        "an approved exception or tight upstream segmentation."
    ),
    "P08": (
        "Rules tied to retired applications may retain legacy network access; observed hits "
        "require dependency and inventory verification before decommissioning."
    ),
    "P09": (
        "Modeled low-trust to high-trust forwarding indicates a potential segmentation gap "
        "at the network boundary and requires policy validation."
    ),
    "P10": (
        "Inconsistent enforcement across firewalls linked to the same security policy can "
        "cause asymmetric access, outages, or unintended bypasses."
    ),
    "P11": (
        "Expired temporary rules leave time-bounded exceptions open beyond their approved "
        "window, widening exposure."
    ),
    "P12": (
        "Governance and review gaps weaken change accountability and auditability; these are "
        "process observations separate from packet-filtering defects."
    ),
}

_EVIDENCE_KIND_LABELS: dict[str, str] = {
    "mangle_edb_fact": "Mangle proof",
    "batfish_differential_compare_filters": "Batfish differential",
    "batfish_filter_line_reachability": "Batfish line reachability",
    "batfish_partial_shadowing": "Batfish shadowing witness",
    "batfish_search_filters_conflict": "Batfish conflict witness",
    "batfish_overly_permissive_witness": "Batfish permit witness",
    "batfish_modeled_reachability": "Batfish boundary trace",
    "batfish_cross_firewall_test_filters": "Batfish cross-FW test",
    "change_event": "Change-log event",
    "rule_metadata": "Rule review metadata",
}

_ACTIVITY_LABELS: dict[str, str] = {
    "request_submitted": "Request submitted",
    "approved": "Approved",
    "rework_requested": "Rework requested",
    "resubmitted": "Resubmitted",
    "change_implemented": "Change implemented",
    "change_implemented_without_approval": "Implemented without approval",
    "review_completed": "Review completed",
}


def category_display_name(category_id: str) -> str:
    """Return human-readable 'PXX · Title' label for a problem category."""
    cid = str(category_id)
    title = PROBLEM_CATALOGUE.get(cid, "")
    return f"{cid} · {title}" if title else cid


def classify_evidence_label(finding: dict[str, Any]) -> str:
    """Return an evidence-type-specific label rather than a misleading yes/no proof flag."""
    if finding.get("proof"):
        return "Mangle proof"
    evidence = finding.get("evidence") or []
    kinds = [str(item.get("kind", "")) for item in evidence if isinstance(item, dict)]
    for kind in kinds:
        if kind in _EVIDENCE_KIND_LABELS:
            return _EVIDENCE_KIND_LABELS[kind]
    engine = str(finding.get("source_engine", "")).lower()
    if "batfish" in engine:
        return "Batfish witness"
    if "governance" in engine:
        return "Governance record"
    if evidence:
        return "Structured evidence"
    return "No evidence recorded"


def describe_classification_basis(finding: dict[str, Any]) -> str:
    """Describe classification status without presenting uncalibrated decimals as probabilities."""
    status = str(finding.get("status", ""))
    engine = str(finding.get("source_engine", ""))
    if status == "confirmed":
        return f"Confirmed by {engine} evidence"
    if status == "candidate":
        return f"Review candidate ({engine}) — human verification required"
    if status == "unknown":
        return "Indeterminate — incomplete telemetry prevents classification"
    if status == "intentional_exception":
        return "Approved intentional exception — tracked separately from defects"
    return f"Recorded by {engine}"


def format_activity_name(activity: str) -> str:
    """Convert raw snake_case process activity identifiers into readable labels."""
    return _ACTIVITY_LABELS.get(activity, activity.replace("_", " ").capitalize())


def describe_process_variant(activities: list[str]) -> tuple[str, str]:
    """Return (short business title, readable event path) for an OPI process variant."""
    path_str = " → ".join(format_activity_name(a) for a in activities)
    if "change_implemented_without_approval" in activities:
        return "Unapproved implementation (bypass)", path_str
    if "rework_requested" in activities:
        return "Approved change with rework", path_str
    if activities == [
        "request_submitted",
        "approved",
        "change_implemented",
        "review_completed",
    ]:
        return "Standard approved change", path_str
    return "Observed change workflow", path_str


def _base_layout(title: str = "", *, height: int = 320, has_legend: bool = False) -> dict[str, Any]:
    top_margin = 72 if has_legend else 46
    return {
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": SURFACE_COLOR,
        "font": {"color": TEXT_PRIMARY, "family": FONT_STACK, "size": 12},
        "title": {
            "text": title,
            "font": {"size": 13.5, "color": TEXT_PRIMARY, "family": FONT_STACK},
            "x": 0.0,
            "xanchor": "left",
            "y": 0.97 if has_legend else 0.95,
            "yanchor": "top",
            "pad": {"l": 2},
        },
        "margin": {"l": 48, "r": 20, "t": top_margin, "b": 44},
        "height": height,
        "hoverlabel": {
            "bgcolor": SURFACE_COLOR,
            "bordercolor": BORDER_COLOR,
            "font": {"family": FONT_STACK, "size": 12, "color": TEXT_PRIMARY},
        },
        "xaxis": {
            "gridcolor": BORDER_COLOR,
            "gridwidth": 1,
            "zeroline": False,
            "linecolor": BORDER_COLOR,
            "tickfont": {"size": 11.5, "color": TEXT_SECONDARY},
            "title_font": {"size": 11.5, "color": TEXT_SECONDARY},
        },
        "yaxis": {
            "gridcolor": BORDER_COLOR,
            "gridwidth": 1,
            "zeroline": False,
            "linecolor": BORDER_COLOR,
            "tickfont": {"size": 11.5, "color": TEXT_SECONDARY},
            "title_font": {"size": 11.5, "color": TEXT_SECONDARY},
        },
        "legend": {
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "left",
            "x": 0.0,
            "font": {"size": 11, "color": TEXT_SECONDARY},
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
    rule_summary: list[dict[str, Any]] | None = None,
) -> pd.DataFrame:
    """Join rules with inventory, telemetry, separated technical/governance status, and roles."""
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
    effective_by_rule: dict[str, list[dict[str, Any]]] = {}
    roles_by_rule: dict[str, set[str]] = {}
    roles_by_rule_finding: dict[str, dict[str, list[str]]] = {}

    for finding in findings:
        fid = str(finding["finding_id"])
        subject_role = (
            "policy_subject"
            if finding.get("subject_role") == "policy_linked_rules"
            else "subject"
        )
        for rule_id in finding.get("subject_ids", []):
            rid = str(rule_id)
            findings_by_rule.setdefault(rid, []).append(finding)
            roles_by_rule.setdefault(rid, set()).add(subject_role)
            r_map = roles_by_rule_finding.setdefault(rid, {})
            if subject_role not in r_map.setdefault(fid, []):
                r_map[fid].append(subject_role)
        for rule_id in finding.get("effective_rule_ids", []):
            rid = str(rule_id)
            effective_by_rule.setdefault(rid, []).append(finding)
            roles_by_rule.setdefault(rid, set()).add("effective_match")
            r_map = roles_by_rule_finding.setdefault(rid, {})
            if "effective_match" not in r_map.setdefault(fid, []):
                r_map[fid].append("effective_match")

    summary_by_rule = {str(r["rule_id"]): r for r in (rule_summary or [])}
    fw_lookup = {str(row["firewall_id"]): row for row in bundle.firewalls.to_dict("records")}
    app_lookup = {
        str(row["application_id"]): row for row in bundle.applications.to_dict("records")
    }
    policy_lookup = {
        str(item["policy_id"]): item for item in bundle.policies.get("policies", [])
    }

    role_order = {"policy_subject": 0, "effective_match": 1, "subject": 2}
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
        eff_findings = effective_by_rule.get(rule_id, [])
        tech_findings = [f for f in rel_findings if str(f["category_id"]) != "P12"]
        gov_findings = [f for f in rel_findings if str(f["category_id"]) == "P12"]

        rel_statuses = sorted(
            {str(item["status"]) for item in rel_findings},
            key=lambda s: -STATUS_PRIORITY.get(s, 0),
        )
        tech_statuses = sorted(
            {str(item["status"]) for item in tech_findings},
            key=lambda s: -STATUS_PRIORITY.get(s, 0),
        )
        gov_statuses = sorted(
            {str(item["status"]) for item in gov_findings},
            key=lambda s: -STATUS_PRIORITY.get(s, 0),
        )

        highest_status = rel_statuses[0] if rel_statuses else "no_finding"
        technical_status = tech_statuses[0] if tech_statuses else "no_finding"
        governance_status = gov_statuses[0] if gov_statuses else "no_finding"

        rel_categories = sorted({str(item["category_id"]) for item in rel_findings})
        tech_categories = sorted(
            {str(item["category_id"]) for item in tech_findings}
            | {
                str(item["category_id"])
                for item in eff_findings
                if str(item["category_id"]) != "P12"
            }
        )
        gov_categories = sorted({str(item["category_id"]) for item in gov_findings})
        all_categories = sorted(set(rel_categories) | set(tech_categories))

        summary_entry = summary_by_rule.get(rule_id)
        if summary_entry and summary_entry.get("roles"):
            ev_roles = list(summary_entry["roles"])
            ev_roles_by_finding = dict(summary_entry.get("roles_by_finding", {}))
        else:
            ev_roles = sorted(
                roles_by_rule.get(rule_id, set()), key=lambda r: (role_order.get(r, 99), r)
            )
            ev_roles_by_finding = roles_by_rule_finding.get(rule_id, {})

        eff_ids = sorted(
            {str(f["finding_id"]) for f in eff_findings}
            - {str(f["finding_id"]) for f in rel_findings}
        )
        all_rel_ids = list(
            dict.fromkeys([str(item["finding_id"]) for item in rel_findings] + eff_ids)
        )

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
                "technical_finding_count": len(tech_findings),
                "governance_finding_count": len(gov_findings),
                "finding_ids": [str(item["finding_id"]) for item in rel_findings],
                "effective_match_finding_ids": eff_ids,
                "all_related_finding_ids": all_rel_ids,
                "finding_category_list": all_categories,
                "finding_categories": ", ".join(all_categories),
                "technical_category_list": tech_categories,
                "technical_categories": ", ".join(
                    category_display_name(c) for c in tech_categories
                ) or "—",
                "governance_categories": ", ".join(
                    category_display_name(c) for c in gov_categories
                ) or "—",
                "finding_category_labels": ", ".join(
                    category_display_name(c) for c in all_categories
                ) or "—",
                "highest_status": highest_status,
                "technical_status": technical_status,
                "governance_status": governance_status,
                "statuses": rel_statuses,
                "evidence_roles": ev_roles,
                "evidence_roles_str": ", ".join(ev_roles) if ev_roles else "—",
                "roles_by_finding": ev_roles_by_finding,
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
    technical_statuses: list[str] | None = None,
    governance_statuses: list[str] | None = None,
    evidence_roles: list[str] | None = None,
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
    if technical_statuses and "technical_status" in df.columns:
        df = df[df["technical_status"].isin(technical_statuses)]
    if governance_statuses and "governance_status" in df.columns:
        df = df[df["governance_status"].isin(governance_statuses)]
    if evidence_roles and "evidence_roles" in df.columns:
        role_set = set(evidence_roles)
        df = df[df["evidence_roles"].apply(lambda roles: bool(set(roles) & role_set))]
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
            "finding_category_labels",
            "evidence_roles_str",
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
    """Prepare a concise Findings table with human-readable category and evidence-type labels."""
    rows = []
    for item in findings:
        cid = str(item.get("category_id", ""))
        subjects = [str(s) for s in item.get("subject_ids", [])]
        actions = (
            sorted({rule_actions[s] for s in subjects if s in rule_actions})
            if rule_actions
            else []
        )
        rows.append(
            {
                "ID": str(item.get("finding_id", "")),
                "Cat": cid,
                "Category": str(item.get("category_title") or PROBLEM_CATALOGUE.get(cid, "")),
                "Status": str(item.get("status", "")),
                "Severity": str(item.get("severity", "")),
                "Rules": ", ".join(subjects),
                "FW": ", ".join(str(f) for f in item.get("firewall_ids", [])),
                "Action": ", ".join(actions) if actions else "—",
                "Engine": str(item.get("source_engine", "")),
                "Evidence": classify_evidence_label(item),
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
                    " ".join(str(s) for s in item.get("effective_rule_ids", [])),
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
                "activity_sequence": " → ".join(format_activity_name(a) for a in activities),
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
    cat_titles = [PROBLEM_CATALOGUE.get(c, c) for c in categories]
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
                customdata=cat_titles,
                marker_color=STATUS_COLORS[status_key],
                hovertemplate="%{x} (%{customdata}) · " + label + ": %{y:,}<extra></extra>",
            )
    layout = _base_layout(
        "Rule & policy findings by category (P01–P11)", height=350, has_legend=True
    )
    layout["barmode"] = "stack"
    layout["xaxis"]["showgrid"] = False
    layout["yaxis"]["title"] = "Records"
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
    layout = _base_layout("Assessment coverage (P01–P12)", height=300, has_legend=True)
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
    layout = _base_layout(
        "Associated records by firewall (non-additive)", height=310, has_legend=True
    )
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
            textfont={"size": 11.5, "color": TEXT_SECONDARY},
            hovertemplate="%{y}: %{x:.3f} s<extra></extra>",
        )
    )
    layout = _base_layout("Execution time (seconds)", height=280)
    layout["margin"] = {"l": 115, "r": 64, "t": 42, "b": 36}
    layout["yaxis"]["autorange"] = "reversed"
    layout["yaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def _radial_text_position(x: float, y: float) -> str:
    """Place outer-ring labels radially outward to avoid overlapping edges or markers."""
    if abs(x) < 0.45:
        return "top center" if y >= 0 else "bottom center"
    if x > 0:
        return "top right" if y > 0.6 else ("bottom right" if y < -0.6 else "middle right")
    return "top left" if y > 0.6 else ("bottom left" if y < -0.6 else "middle left")


def declared_topology_figure(
    topology: dict[str, Any],
    zones: pd.DataFrame,
    firewalls: pd.DataFrame,
    assets: pd.DataFrame,
) -> go.Figure:
    """Readable declared topology diagram with clear edges, larger nodes, and outward labels."""
    zone_lookup = {str(r["zone_id"]): r for r in zones.to_dict("records")}
    fw_lookup = {str(r["firewall_id"]): r for r in firewalls.to_dict("records")}
    asset_counts = assets.groupby("zone_id").size().to_dict() if not assets.empty else {}

    fw_nodes = [n for n in topology.get("nodes", []) if n.get("node_type") == "firewall"]
    zone_nodes = [n for n in topology.get("nodes", []) if n.get("node_type") == "zone"]

    positions: dict[str, tuple[float, float]] = {}
    for idx, node in enumerate(fw_nodes):
        angle = 2 * math.pi * idx / max(len(fw_nodes), 1) - math.pi / 2
        positions[str(node["node_id"])] = (1.25 * math.cos(angle), 1.25 * math.sin(angle))
    for idx, node in enumerate(zone_nodes):
        angle = 2 * math.pi * idx / max(len(zone_nodes), 1) - math.pi / 2
        positions[str(node["node_id"])] = (2.65 * math.cos(angle), 2.65 * math.sin(angle))

    fw_edge_x: list[float | None] = []
    fw_edge_y: list[float | None] = []
    zone_edge_x: list[float | None] = []
    zone_edge_y: list[float | None] = []
    fw_id_set = {str(n["node_id"]) for n in fw_nodes}

    for link in topology.get("links", []):
        src = str(link["source_id"])
        dst = str(link["target_id"])
        if src in positions and dst in positions:
            x0, y0 = positions[src]
            x1, y1 = positions[dst]
            if src in fw_id_set and dst in fw_id_set:
                fw_edge_x.extend([x0, x1, None])
                fw_edge_y.extend([y0, y1, None])
            else:
                zone_edge_x.extend([x0, x1, None])
                zone_edge_y.extend([y0, y1, None])

    fig = go.Figure()
    if zone_edge_x:
        fig.add_trace(
            go.Scatter(
                x=zone_edge_x,
                y=zone_edge_y,
                mode="lines",
                line={"width": 1.8, "color": EDGE_COLOR},
                hoverinfo="none",
                name="Zone link",
            )
        )
    if fw_edge_x:
        fig.add_trace(
            go.Scatter(
                x=fw_edge_x,
                y=fw_edge_y,
                mode="lines",
                line={"width": 2.4, "color": "#7A869A", "dash": "solid"},
                hoverinfo="none",
                name="Inter-firewall link",
            )
        )

    fw_x, fw_y, fw_text, fw_pos, fw_hover = [], [], [], [], []
    for node in fw_nodes:
        nid = str(node["node_id"])
        x, y = positions[nid]
        info = fw_lookup.get(nid, {})
        loc = info.get("location", "")
        fw_x.append(x)
        fw_y.append(y)
        fw_text.append(f"<b>{nid}</b><br>{loc}" if loc else f"<b>{nid}</b>")
        fw_pos.append("bottom center" if y <= 0 else "top center")
        fw_hover.append(
            f"<b>{nid} · {info.get('name', nid)}</b><br>"
            f"Location: {loc or 'N/A'}<br>"
            f"Platform: {info.get('vendor', '')} {info.get('platform', '')}<br>"
            "Declared inventory node (not reachability)"
        )
    fig.add_trace(
        go.Scatter(
            x=fw_x,
            y=fw_y,
            mode="markers+text",
            text=fw_text,
            textposition=fw_pos,
            textfont={"size": 11.5, "color": TEXT_PRIMARY},
            hovertext=fw_hover,
            hoverinfo="text",
            marker={
                "size": 30,
                "color": ACCENT_COLOR,
                "symbol": "square",
                "line": {"width": 2, "color": BG_COLOR},
            },
            name="Firewall",
        )
    )

    trust_colors = {"high": CONFIRMED_COLOR, "medium": WARNING_COLOR, "low": TEXT_SECONDARY}
    for trust_level in ("high", "medium", "low"):
        zx, zy, zt, zp, zh = [], [], [], [], []
        for node in zone_nodes:
            nid = str(node["node_id"])
            info = zone_lookup.get(nid, {})
            if str(info.get("trust_level", "medium")).lower() != trust_level:
                continue
            x, y = positions[nid]
            cidr = info.get("cidr", "")
            zx.append(x)
            zy.append(y)
            zt.append(f"<b>{nid}</b><br>{cidr}" if cidr else f"<b>{nid}</b>")
            zp.append(_radial_text_position(x, y))
            zh.append(
                f"<b>{nid} ({info.get('name', nid)})</b><br>"
                f"CIDR: {cidr or 'N/A'}<br>"
                f"Trust level: {trust_level}<br>"
                f"Assets: {int(asset_counts.get(nid, 0))}<br>"
                "Declared segment metadata (not verified reachability)"
            )
        if zx:
            fig.add_trace(
                go.Scatter(
                    x=zx,
                    y=zy,
                    mode="markers+text",
                    text=zt,
                    textposition=zp,
                    textfont={"size": 11.5, "color": TEXT_PRIMARY},
                    hovertext=zh,
                    hoverinfo="text",
                    marker={
                        "size": 26,
                        "color": trust_colors[trust_level],
                        "symbol": "circle",
                        "line": {"width": 2, "color": BG_COLOR},
                    },
                    name=f"{trust_level.title()} trust zone",
                )
            )

    layout = _base_layout(
        "Declared network topology (inventory metadata · not verified reachability)",
        height=600,
        has_legend=True,
    )
    layout["margin"] = {"l": 24, "r": 24, "t": 78, "b": 24}
    layout["xaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "range": [-4.1, 4.1],
    }
    layout["yaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "scaleanchor": "x",
        "range": [-3.55, 3.55],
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
            textfont={"family": FONT_STACK, "size": 11.5, "color": TEXT_PRIMARY},
            hovertemplate="Src: %{y}<br>Dst: %{x}<br>Configured rules: %{z}<extra></extra>",
        )
    )
    layout = _base_layout(
        "Configured rule counts by declared zone (not verified reachability)", height=420
    )
    layout["margin"] = {"l": 118, "r": 20, "t": 44, "b": 84}
    layout["xaxis"]["showgrid"] = False
    layout["yaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def opi_dfg_figure(opi_metrics: dict[str, Any]) -> go.Figure:
    """Readable directly-follows process graph from genuine OPI discovery metrics."""
    dfg = opi_metrics.get("directly_follows", [])
    bn_lookup = {
        (b["source_activity"], b["target_activity"]): b
        for b in opi_metrics.get("bottlenecks", [])
    }

    default_coords: dict[str, tuple[float, float]] = {
        "request_submitted": (0.0, 0.45),
        "approved": (1.85, 0.95),
        "rework_requested": (2.35, 2.15),
        "resubmitted": (0.65, 2.15),
        "change_implemented": (3.75, 0.95),
        "change_implemented_without_approval": (2.35, -0.75),
        "review_completed": (5.55, 0.35),
    }
    activities = sorted({edge["source"] for edge in dfg} | {edge["target"] for edge in dfg})
    coords: dict[str, tuple[float, float]] = {}
    extra_idx = 0
    for act in activities:
        if act in default_coords:
            coords[act] = default_coords[act]
        else:
            coords[act] = (extra_idx * 1.4, -1.6)
            extra_idx += 1

    fig = go.Figure()
    annotations: list[dict[str, Any]] = []
    max_freq = max((int(edge["frequency"]) for edge in dfg), default=1) or 1

    # Legend entries for edge semantics
    for legend_label, legend_color in (
        ("Standard transition", ACCENT_COLOR),
        ("Review bottleneck (>5 d mean)", WARNING_COLOR),
        ("Approval bypass path", CONFIRMED_COLOR),
    ):
        fig.add_trace(
            go.Scatter(
                x=[None],
                y=[None],
                mode="lines",
                line={"width": 3, "color": legend_color},
                name=legend_label,
                hoverinfo="none",
            )
        )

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
        width = 1.6 + 3.0 * (freq / max_freq)

        mx, my = (x0 + x1) / 2.0, (y0 + y1) / 2.0
        label_dx, label_dy = 0.0, 0.19
        if src == "resubmitted" and dst == "approved":
            mx -= 0.18
            my -= 0.18
            label_dx, label_dy = -0.35, -0.05
        elif src == "approved" and dst == "rework_requested":
            mx += 0.2
            label_dx, label_dy = 0.35, 0.05
        elif src == "rework_requested" and dst == "resubmitted":
            label_dy = 0.22
        elif is_bypass and dst == "review_completed":
            label_dy = -0.24
        elif is_bypass:
            label_dy = -0.22

        fig.add_trace(
            go.Scatter(
                x=[x0, mx, x1],
                y=[y0, my, y1],
                mode="lines",
                line={"width": width, "color": edge_color},
                hovertext=(
                    f"<b>{format_activity_name(src)} → {format_activity_name(dst)}</b><br>"
                    f"Frequency: {freq:,} cases<br>"
                    f"Mean duration: {mean_days:.2f} d"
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
                "arrowsize": 1.15,
                "arrowwidth": 1.6,
                "arrowcolor": edge_color,
            }
        )
        annotations.append(
            {
                "x": mx + label_dx,
                "y": my + label_dy,
                "text": f"{freq} · {mean_days:.1f}d",
                "showarrow": False,
                "font": {"size": 10.5, "color": TEXT_PRIMARY, "family": FONT_STACK},
                "bgcolor": BG_COLOR,
                "bordercolor": BORDER_COLOR,
                "borderwidth": 1,
                "borderpad": 3,
            }
        )

    starts = set(opi_metrics.get("start_activities", {}))
    ends = set(opi_metrics.get("end_activities", {}))
    node_x, node_y, node_labels, node_pos, node_colors, node_hover = [], [], [], [], [], []
    for act in activities:
        x, y = coords[act]
        node_x.append(x)
        node_y.append(y)
        readable = format_activity_name(act)
        node_labels.append(f"<b>{readable.replace(' ', '<br>')}</b>")
        node_pos.append("top center" if y > 1.5 else "bottom center")
        if "without_approval" in act:
            color = CONFIRMED_COLOR
        elif act in starts or act in ends:
            color = ACCENT_COLOR
        else:
            color = "#6E7684"
        node_colors.append(color)
        role = (
            "Start activity"
            if act in starts
            else "End activity"
            if act in ends
            else "Intermediate activity"
        )
        node_hover.append(f"<b>{readable}</b><br>Raw event: {act}<br>{role}")

    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_labels,
            textposition=node_pos,
            textfont={"size": 11.5, "color": TEXT_PRIMARY},
            hovertext=node_hover,
            hoverinfo="text",
            marker={
                "size": 28,
                "color": node_colors,
                "line": {"width": 2, "color": BG_COLOR},
            },
            showlegend=False,
        )
    )

    layout = _base_layout(
        "OPI directly-follows process graph (transition count · mean days)",
        height=490,
        has_legend=True,
    )
    layout["margin"] = {"l": 24, "r": 24, "t": 76, "b": 24}
    layout["annotations"] = annotations
    layout["xaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "range": [-0.85, 6.4],
    }
    layout["yaxis"] = {
        "showgrid": False,
        "zeroline": False,
        "showticklabels": False,
        "range": [-1.55, 2.85],
    }
    fig.update_layout(**layout)
    return fig


def opi_variants_figure(opi_metrics: dict[str, Any]) -> go.Figure:
    variants = opi_metrics.get("variants", [])
    labels: list[str] = []
    hovers: list[str] = []
    for idx, var in enumerate(variants, start=1):
        title, path_str = describe_process_variant(var["activities"])
        labels.append(f"V{idx} · {title}")
        hovers.append(f"<b>{title}</b><br>{path_str}")
    counts = [int(v["case_count"]) for v in variants]
    texts = [f"{v['case_count']:,} ({v['percentage']:.1f}%)" for v in variants]
    colors = [
        CONFIRMED_COLOR
        if "change_implemented_without_approval" in v["activities"]
        else (WARNING_COLOR if "rework_requested" in v["activities"] else ACCENT_COLOR)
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
            textfont={"size": 11.5, "color": TEXT_PRIMARY},
            hovertext=hovers,
            hovertemplate="%{hovertext}<br>Cases: %{x:,}<extra></extra>",
        )
    )
    max_x = max(counts, default=1)
    layout = _base_layout("Observed change-process variants (OPI)", height=245)
    layout["margin"] = {"l": 275, "r": 96, "t": 42, "b": 34}
    layout["xaxis"]["range"] = [0, max_x * 1.28]
    layout["yaxis"]["autorange"] = "reversed"
    layout["yaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig


def opi_bottlenecks_figure(opi_metrics: dict[str, Any]) -> go.Figure:
    bottlenecks = opi_metrics.get("bottlenecks", [])
    labels = [
        f"{format_activity_name(b['source_activity'])} → "
        f"{format_activity_name(b['target_activity'])}"
        for b in bottlenecks
    ]
    mean_d = [round(float(b["mean_seconds"]) / 86400.0, 2) for b in bottlenecks]
    p90_d = [round(float(b["p90_seconds"]) / 86400.0, 2) for b in bottlenecks]
    fig = go.Figure()
    fig.add_bar(
        name="Mean (days)",
        y=labels,
        x=mean_d,
        orientation="h",
        marker_color=ACCENT_COLOR,
        hovertemplate="%{y}<br>Mean: %{x:.2f} d<extra></extra>",
    )
    fig.add_bar(
        name="P90 (days)",
        y=labels,
        x=p90_d,
        orientation="h",
        marker_color=WARNING_COLOR,
        hovertemplate="%{y}<br>P90: %{x:.2f} d<extra></extra>",
    )
    layout = _base_layout(
        "Transition durations — Mean vs P90 (days)", height=380, has_legend=True
    )
    layout["barmode"] = "group"
    layout["yaxis"]["autorange"] = "reversed"
    layout["yaxis"]["showgrid"] = False
    layout["margin"] = {"l": 340, "r": 24, "t": 74, "b": 38}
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
    layout = _base_layout("Case throughput distribution (days)", height=280)
    layout["xaxis"]["title"] = "Days"
    layout["yaxis"]["title"] = "Cases"
    layout["xaxis"]["showgrid"] = False
    fig.update_layout(**layout)
    return fig
