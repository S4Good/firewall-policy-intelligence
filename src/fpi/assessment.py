"""Assessment orchestration; ground truth is opt-in and handled only by benchmarking."""

from __future__ import annotations

import ipaddress
import os
import time
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE, evaluate_batfish
from fpi.adapters.mangle import evaluate_mangle
from fpi.benchmarking import compare_with_ground_truth
from fpi.findings import PROBLEM_CATALOGUE, aggregate_findings, summarize_findings
from fpi.ingestion import DatasetBundle, load_dataset
from fpi.ingestion.telemetry import analyze_usage_telemetry_duckdb
from fpi.normalization import normalize_dataset
from fpi.process_intelligence import analyze_change_process
from fpi.reporting.provenance import build_fresh_execution_provenance, utc_now_iso
from fpi.schema import validate_dataset

REPO_ROOT = Path(__file__).resolve().parents[2]


def _portable_path(path: Path) -> str:
    """Format a path relative to the repository root with POSIX separators when possible."""
    resolved = path.expanduser().resolve()
    try:
        return Path(os.path.relpath(resolved, REPO_ROOT)).as_posix()
    except ValueError:
        return resolved.as_posix()

# Categories that require packet-space / ACL reachability semantics (Batfish)
_BATFISH_CATEGORY_SPECS: dict[str, tuple[str, str, str]] = {
    "P02": (
        "pybatfish",
        "Batfish filterLineReachability and differential compareFilters verified removal "
        "equivalence for same-action redundant rules.",
        "Redundancy requires packet-space containment semantics across ordered ACL entries.",
    ),
    "P03": (
        "pybatfish",
        "Batfish filterLineReachability identified unreachable shadowed filter lines.",
        "Full shadowing requires packet-space coverage analysis across ordered ACL entries.",
    ),
    "P04": (
        "pybatfish",
        "Batfish findMatchingFilterLines and searchFilters proved intercepted and remaining "
        "reachable packet spaces.",
        "Partial shadowing requires packet-space overlap analysis across ordered ACL entries.",
    ),
    "P05": (
        "pybatfish",
        "Batfish findMatchingFilterLines and searchFilters proved opposing-action conflicts "
        "with concrete witness flows.",
        "Rule conflicts require packet-space overlap analysis with differing actions.",
    ),
    "P07": (
        "pybatfish+policy-context; mangle-go",
        "Python selected broad rules; Batfish supplied a matching permitted witness. "
        "This is a scope heuristic, not a comparison with complete business requirements. "
        "Mangle surfaced approved exceptions separately.",
        "Broad-access risk evaluation requires packet-space/service-scope analysis; "
        "Mangle emits approved exceptions only.",
    ),
    "P09": (
        "pybatfish+policy-context",
        "Python applied a low-to-high zone-trust baseline; Batfish reachability and "
        "testFilters supplied a modeled forwarding witness. EXITS_NETWORK is a boundary "
        "result, not proof of destination host/service delivery or authoritative policy intent.",
        "Segmentation violations require routed network reachability and interface-attached "
        "ACL evaluation, not declared zone metadata alone.",
    ),
    "P10": (
        "pybatfish+policy-context",
        "Batfish testFilters compared effective actions across firewalls linked to shared "
        "security requirements.",
        "Cross-firewall disagreement requires effective actions in comparable policy scopes. "
        "Agreement on selected probes does not prove complete ACL equivalence.",
    ),
}

_CORE_EXECUTED_CATEGORIES: dict[str, tuple[str, str]] = {
    "P01": (
        "mangle-go",
        "Exact enabled duplicate rule detection on same firewall/ACL with provenance proofs.",
    ),
    "P06": (
        "mangle-go; duckdb",
        "DuckDB SQL telemetry rollup and Mangle logic: complete-window zero-hit as candidate, "
        "incomplete telemetry as unknown.",
    ),
    "P08": (
        "mangle-go",
        "Retired-application linkage detection as review candidate with provenance proofs.",
    ),
    "P11": (
        "mangle-go",
        "Expired temporary rule confirmation and in-date approved temporary exceptions.",
    ),
    "P12": (
        "fpi-custom-governance-check",
        "Deterministic checks for unapproved changes, overdue review SLAs, stale reviews, "
        "and missing owner/justification metadata.",
    ),
}


def _compute_obsolete_references(bundle: DatasetBundle) -> dict[str, Any]:
    retired_apps_df = bundle.applications[
        bundle.applications["status"].astype(str).str.lower().eq("retired")
    ]
    retired_app_ids = set(retired_apps_df["application_id"].astype(str))
    decom_assets_df = bundle.assets[
        bundle.assets["status"].astype(str).str.lower().eq("decommissioned")
    ]

    usage = bundle.usage
    complete_usage = usage[usage["telemetry_status"].astype(str).eq("complete")]
    hits_by_rule = (
        complete_usage.groupby("rule_id", sort=False)["hits"].sum().to_dict()
        if not complete_usage.empty
        else {}
    )

    retired_app_rules = bundle.rules[
        bundle.rules["application_id"].astype(str).isin(retired_app_ids)
    ]
    retired_rule_ids = sorted(retired_app_rules["rule_id"].astype(str).tolist())
    retired_rules_with_hits = [
        rid for rid in retired_rule_ids if int(hits_by_rule.get(rid, 0)) > 0
    ]
    retired_rules_total_hits = sum(int(hits_by_rule.get(rid, 0)) for rid in retired_rule_ids)

    decom_networks = [
        (
            str(row["asset_id"]),
            ipaddress.ip_network(str(row["cidr"]), strict=True),
            str(row["application_id"]),
            str(row["zone_id"]),
        )
        for row in decom_assets_df.to_dict("records")
    ]
    exact_matches: list[dict[str, str]] = []
    broad_overlaps: list[dict[str, str]] = []
    broad_overlap_rule_ids: set[str] = set()

    for rule in bundle.rules.to_dict("records"):
        rule_id = str(rule["rule_id"])
        src_net = ipaddress.ip_network(str(rule["source_cidr"]), strict=True)
        dst_net = ipaddress.ip_network(str(rule["destination_cidr"]), strict=True)
        for asset_id, asset_net, app_id, zone_id in decom_networks:
            if src_net == asset_net or dst_net == asset_net:
                exact_matches.append(
                    {
                        "rule_id": rule_id,
                        "asset_id": asset_id,
                        "asset_cidr": str(asset_net),
                        "application_id": app_id,
                        "zone_id": zone_id,
                    }
                )
            elif asset_net.subnet_of(src_net) or asset_net.subnet_of(dst_net):
                broad_overlap_rule_ids.add(rule_id)
                broad_overlaps.append(
                    {
                        "rule_id": rule_id,
                        "asset_id": asset_id,
                        "asset_cidr": str(asset_net),
                        "source_cidr": str(src_net),
                        "destination_cidr": str(dst_net),
                    }
                )

    return {
        "retired_applications_count": len(retired_apps_df),
        "retired_applications": [
            {
                "application_id": str(row["application_id"]),
                "name": str(row.get("name", "")),
                "owner": str(row.get("owner", "")),
                "status": str(row["status"]),
            }
            for row in retired_apps_df.to_dict("records")
        ],
        "decommissioned_assets_count": len(decom_assets_df),
        "decommissioned_assets": [
            {
                "asset_id": str(row["asset_id"]),
                "name": str(row.get("name", "")),
                "zone_id": str(row["zone_id"]),
                "cidr": str(row["cidr"]),
                "application_id": str(row["application_id"]),
                "status": str(row["status"]),
            }
            for row in decom_assets_df.to_dict("records")
        ],
        "rules_referencing_retired_applications_count": len(retired_rule_ids),
        "rules_referencing_retired_applications": retired_rule_ids,
        "retired_application_rules_with_observed_hits_count": len(retired_rules_with_hits),
        "retired_application_rules_total_observed_hits": retired_rules_total_hits,
        "usage_interpretation": (
            "Hits are historical observations for rules linked to retired inventory entries. "
            "The available inventory has no retirement effective date to compare with them. "
            "They do not prove current application activity or safe removal."
        ),
        "rules_exact_cidr_match_decommissioned_asset_count": len(exact_matches),
        "rules_exact_cidr_match_decommissioned_asset": exact_matches,
        "rules_broad_cidr_covering_decommissioned_asset_count": len(broad_overlap_rule_ids),
        "rules_broad_cidr_covering_decommissioned_asset_pairs": len(broad_overlaps),
        "note": (
            "Broad CIDR overlaps (/16 or 0.0.0.0/0 rules whose address space includes a "
            "decommissioned /32 host IP) are distinct from dedicated host rules and do not "
            "imply the broad rule is obsolete."
        ),
    }


def _compute_temporary_rules(
    bundle: DatasetBundle, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    assessment_date = bundle.manifest["assessment_date"]
    temp_df = bundle.rules[bundle.rules["temporary"]]
    approved_temp_ids = {
        rid
        for finding in findings
        if finding["category_id"] == "P11" and finding["status"] == "intentional_exception"
        for rid in finding.get("subject_ids", [])
    }
    details: list[dict[str, Any]] = []
    expired = 0
    in_date = 0
    for row in temp_df.to_dict("records"):
        rule_id = str(row["rule_id"])
        exp = row["expiration_date"]
        is_expired = bool(pd.notna(exp) and exp < assessment_date)
        if is_expired:
            expired += 1
        else:
            in_date += 1
        details.append(
            {
                "rule_id": rule_id,
                "firewall_id": str(row["firewall_id"]),
                "enabled": bool(row["enabled"]),
                "expiration_date": exp.isoformat() if pd.notna(exp) else None,
                "expired": is_expired,
                "approved_in_date_exception": rule_id in approved_temp_ids,
                "owner": str(row["owner"]),
                "business_justification": str(row["business_justification"]),
            }
        )
    return {
        "total_temporary_rules": len(details),
        "expired_count": expired,
        "active_in_date_count": in_date,
        "approved_in_date_exception_count": len(approved_temp_ids),
        "details": details,
    }


def _compute_governance_summary(
    bundle: DatasetBundle, custom_governance: dict[str, Any]
) -> dict[str, Any]:
    violations = custom_governance.get("violations", [])
    by_reason = Counter(str(item["reason"]) for item in violations)
    unique_rules = {str(item["rule_id"]) for item in violations}
    review_dates = Counter(
        value.isoformat() if pd.notna(value) else "missing"
        for value in bundle.rules["last_review_date"]
    )
    return {
        "origin": custom_governance.get("origin"),
        "total_violations": len(violations),
        "unique_rules_with_violations": len(unique_rules),
        "by_reason": dict(sorted(by_reason.items())),
        "review_sla_days": custom_governance.get("review_sla_days"),
        "rule_review_interval_days": custom_governance.get("rule_review_interval_days"),
        "rule_last_review_date_distribution": dict(sorted(review_dates.items())),
    }


def _compute_coverage_and_engines(
    mangle: dict[str, Any],
    opi: dict[str, Any],
    custom_governance: dict[str, Any],
    duckdb_telemetry: dict[str, Any],
    batfish: dict[str, Any],
    findings_summary: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    batfish_executed = (
        batfish.get("status") == "available"
        and batfish.get("analysis_status") == "parsed"
        and bool(batfish.get("categories_evaluated"))
    )
    batfish_evaluated_set = set(batfish.get("categories_evaluated", []))
    by_category = findings_summary["by_category"]

    coverage_matrix: list[dict[str, Any]] = []
    for cat_id, title in PROBLEM_CATALOGUE.items():
        cat_counts = by_category.get(cat_id, {})
        if cat_id in _CORE_EXECUTED_CATEGORIES:
            engine_name, detail = _CORE_EXECUTED_CATEGORIES[cat_id]
            coverage_matrix.append(
                {
                    "category_id": cat_id,
                    "title": title,
                    "execution_state": "executed",
                    "engine": engine_name,
                    "finding_count": int(cat_counts.get("total", 0)),
                    "confirmed": int(cat_counts.get("confirmed", 0)),
                    "candidate": int(cat_counts.get("candidate", 0)),
                    "unknown": int(cat_counts.get("unknown", 0)),
                    "intentional_exception": int(cat_counts.get("intentional_exception", 0)),
                    "detail": detail,
                }
            )
        elif cat_id in _BATFISH_CATEGORY_SPECS:
            bf_engine, exec_detail, unavail_detail = _BATFISH_CATEGORY_SPECS[cat_id]
            if batfish_executed and cat_id in batfish_evaluated_set:
                coverage_matrix.append(
                    {
                        "category_id": cat_id,
                        "title": title,
                        "execution_state": "executed",
                        "engine": bf_engine,
                        "finding_count": int(cat_counts.get("total", 0)),
                        "confirmed": int(cat_counts.get("confirmed", 0)),
                        "candidate": int(cat_counts.get("candidate", 0)),
                        "unknown": int(cat_counts.get("unknown", 0)),
                        "intentional_exception": int(cat_counts.get("intentional_exception", 0)),
                        "detail": exec_detail,
                    }
                )
            elif cat_id == "P07":
                coverage_matrix.append(
                    {
                        "category_id": cat_id,
                        "title": title,
                        "execution_state": "partially_executed_batfish_unavailable",
                        "engine": "mangle-go (approved exceptions only); pybatfish (unavailable)",
                        "finding_count": int(cat_counts.get("total", 0)),
                        "confirmed": int(cat_counts.get("confirmed", 0)),
                        "candidate": int(cat_counts.get("candidate", 0)),
                        "unknown": int(cat_counts.get("unknown", 0)),
                        "intentional_exception": int(cat_counts.get("intentional_exception", 0)),
                        "detail": f"{BATFISH_UNAVAILABLE_MESSAGE} {unavail_detail}",
                    }
                )
            else:
                coverage_matrix.append(
                    {
                        "category_id": cat_id,
                        "title": title,
                        "execution_state": "unavailable",
                        "engine": "pybatfish (unavailable)",
                        "finding_count": None,
                        "confirmed": None,
                        "candidate": None,
                        "unknown": None,
                        "intentional_exception": None,
                        "detail": f"{BATFISH_UNAVAILABLE_MESSAGE} {unavail_detail}",
                    }
                )

    bf_version = (
        batfish.get("component_versions", {}).get("Batfish") or "2026.9.17.3748 (client)"
    )
    batfish_display = batfish.get("display_status") or (
        "Batfish snapshot parsed and verified." if batfish_executed else BATFISH_UNAVAILABLE_MESSAGE
    )
    engine_availability = [
        {
            "engine_id": "pybatfish",
            "name": "Batfish / Pybatfish",
            "version": str(bf_version),
            "status": batfish.get("status", "unavailable"),
            "analysis_status": batfish.get("analysis_status", "not_run"),
            "display_status": batfish_display,
            "execution_time_seconds": batfish.get("execution_time_seconds"),
            "scope": (
                "Cisco IOS ACL parsing, packet-space shadowing/redundancy/conflict, "
                "broad-access checks, cross-firewall comparison, and routed reachability "
                "(P02, P03, P04, P05, P07, P09, P10)."
            ),
        },
        {
            "engine_id": "mangle-go",
            "name": mangle.get("engine", "Google Mangle"),
            "version": mangle.get("engine_version", "unknown"),
            "status": "available" if mangle.get("analysis_status") == "completed" else "error",
            "analysis_status": mangle.get("analysis_status", "unknown"),
            "execution_time_seconds": mangle.get("execution_time_seconds"),
            "scope": (
                "Declarative logic for P01, P06, P08, P11 and approved exceptions with proofs."
            ),
        },
        {
            "engine_id": "duckdb",
            "name": "DuckDB Telemetry Analytics",
            "version": duckdb_telemetry.get("version", "unknown"),
            "status": "available" if duckdb_telemetry.get("status") == "completed" else "error",
            "analysis_status": duckdb_telemetry.get("status", "completed"),
            "execution_time_seconds": duckdb_telemetry.get("execution_time_seconds"),
            "scope": "SQL aggregation of rule usage telemetry completeness and zero-hit windows.",
        },
        {
            "engine_id": "opi",
            "name": opi.get("engine", "Open Process Intelligence"),
            "version": opi.get("version", "unknown"),
            "status": "available" if opi.get("status") == "completed" else "error",
            "analysis_status": opi.get("status", "unknown"),
            "execution_time_seconds": opi.get("execution_time_seconds"),
            "scope": "Change-request process discovery, variants, throughput, and bottlenecks.",
        },
        {
            "engine_id": "fpi-custom-governance-check",
            "name": "FPI Custom Governance Checks",
            "version": "1.0",
            "status": "available",
            "analysis_status": custom_governance.get("status", "completed"),
            "execution_time_seconds": custom_governance.get("execution_time_seconds"),
            "scope": (
                "Deterministic policy checks (separate from OPI) for P12 approval, SLA, "
                "review freshness, and required metadata."
            ),
        },
    ]
    return coverage_matrix, engine_availability


def summarize_execution_timings(
    timings: dict[str, Any], *, is_offline_refresh: bool = False
) -> dict[str, Any]:
    """Explain sequential component timers within pipeline wall-clock time."""
    engine_keys = (
        "duckdb_telemetry_seconds", "mangle_seconds", "opi_seconds",
        "custom_governance_seconds", "batfish_seconds",
    )
    pipeline_keys = (
        "ingestion_seconds", "validation_seconds", "normalization_seconds",
        "aggregation_seconds", "summary_seconds", "benchmark_seconds",
    )
    engines = sum(float(timings.get(key, 0) or 0) for key in engine_keys)
    pipeline = sum(float(timings.get(key, 0) or 0) for key in pipeline_keys)
    total = float(timings.get("total_seconds", 0) or 0)
    provenance_sentence = (
        "These are saved-run timings preserved from the original assessment."
        if is_offline_refresh
        else "Timings were recorded during this assessment execution."
    )
    return {
        "component_seconds": round(engines, 6),
        "other_instrumented_pipeline_seconds": round(pipeline, 6),
        "remaining_overhead_seconds": round(total - engines - pipeline, 6),
        "wall_clock_seconds": total,
        "note": (
            "The five component timers are sequential, not nested. Wall-clock time also "
            "includes ingestion, validation, normalization, aggregation, summary, optional "
            "benchmarking and uninstrumented orchestration/serialization overhead. "
            f"Report rendering is outside the assessment timer. {provenance_sentence}"
        ),
    }


def run_assessment(
    dataset_directory: Path | str,
    benchmark: bool = False,
    batfish_snapshot: Path | str | None = None,
    batfish_network: str = "fpi-local",
    batfish_snapshot_name: str = "fpi-snapshot",
    review_sla_days: int = 30,
    rule_review_interval_days: int = 180,
) -> dict[str, Any]:
    total_start = time.perf_counter()

    t0 = time.perf_counter()
    bundle = load_dataset(dataset_directory)
    ingestion_seconds = round(time.perf_counter() - t0, 6)

    t0 = time.perf_counter()
    validate_dataset(bundle)
    validation_seconds = round(time.perf_counter() - t0, 6)

    t0 = time.perf_counter()
    normalized = normalize_dataset(bundle)
    normalization_seconds = round(time.perf_counter() - t0, 6)

    duckdb_telemetry = analyze_usage_telemetry_duckdb(normalized)
    mangle = evaluate_mangle(normalized)
    process = analyze_change_process(
        normalized,
        review_sla_days=review_sla_days,
        rule_review_interval_days=rule_review_interval_days,
    )

    if batfish_snapshot is not None:
        batfish_result = evaluate_batfish(
            normalized,
            batfish_snapshot,
            network_name=batfish_network,
            snapshot_name=batfish_snapshot_name,
        )
        batfish_seconds = float(batfish_result.get("execution_time_seconds", 0.0))
    else:
        batfish_seconds = 0.0
        batfish_result = {
            "engine": "pybatfish",
            "status": "not_requested",
            "analysis_status": "not_run",
            "display_status": BATFISH_UNAVAILABLE_MESSAGE,
            "execution_time_seconds": 0.0,
            "findings": [],
            "reason": "Pass a Batfish snapshot directory to request an actual backend parse.",
        }

    t0 = time.perf_counter()
    findings = aggregate_findings(mangle, process, rules=normalized.rules, batfish=batfish_result)
    aggregation_seconds = round(time.perf_counter() - t0, 6)

    t0 = time.perf_counter()
    findings_summary = summarize_findings(findings, normalized.rules, normalized.firewalls)
    obsolete_references = _compute_obsolete_references(normalized)
    temporary_rules = _compute_temporary_rules(normalized, findings)
    governance_summary = _compute_governance_summary(
        normalized, process["custom_governance_checks"]
    )
    coverage_matrix, engine_availability = _compute_coverage_and_engines(
        mangle,
        process["opi_metrics"],
        process["custom_governance_checks"],
        duckdb_telemetry,
        batfish_result,
        findings_summary,
    )
    summary_seconds = round(time.perf_counter() - t0, 6)

    benchmark_result: dict[str, Any] | None = None
    benchmark_seconds = 0.0
    if benchmark:
        t0 = time.perf_counter()
        benchmark_result = compare_with_ground_truth(normalized.directory, findings)
        benchmark_seconds = round(time.perf_counter() - t0, 6)

    total_seconds = round(time.perf_counter() - total_start, 6)
    executed_at = utc_now_iso()
    batfish_executed = (
        batfish_result.get("status") == "available"
        and batfish_result.get("analysis_status") == "parsed"
        and bool(batfish_result.get("categories_evaluated"))
    )
    engines_executed = [
        eng["engine_id"]
        for eng in engine_availability
        if eng.get("status") == "available"
        and eng.get("analysis_status") in {"completed", "parsed"}
    ]
    execution_provenance = build_fresh_execution_provenance(
        dataset_assessment_date=normalized.manifest["assessment_date"].isoformat(),
        executed_at=executed_at,
        batfish_executed=batfish_executed,
        engines_executed=engines_executed,
        report_generated_at=executed_at,
    )

    inventory = {
        "firewalls": int(len(normalized.firewalls)),
        "firewall_rules": int(len(normalized.rules)),
        "enabled_rules": int(normalized.rules["enabled"].sum()),
        "disabled_rules": int((~normalized.rules["enabled"]).sum()),
        "temporary_rules": int(normalized.rules["temporary"].sum()),
        "network_zones": int(len(normalized.zones)),
        "applications": int(len(normalized.applications)),
        "active_applications": int(
            normalized.applications["status"].astype(str).str.lower().eq("active").sum()
        ),
        "retired_applications": int(
            normalized.applications["status"].astype(str).str.lower().eq("retired").sum()
        ),
        "assets": int(len(normalized.assets)),
        "active_assets": int(
            normalized.assets["status"].astype(str).str.lower().eq("active").sum()
        ),
        "decommissioned_assets": int(
            normalized.assets["status"].astype(str).str.lower().eq("decommissioned").sum()
        ),
        "change_requests": int(normalized.events["case_id"].nunique()),
        "change_events": int(len(normalized.events)),
        "usage_records": int(len(normalized.usage)),
        "observation_days": int(normalized.manifest["observation_days"]),
    }

    execution_timings = {
        "ingestion_seconds": ingestion_seconds,
        "validation_seconds": validation_seconds,
        "normalization_seconds": normalization_seconds,
        "duckdb_telemetry_seconds": duckdb_telemetry.get("execution_time_seconds", 0.0),
        "mangle_seconds": mangle.get("execution_time_seconds", 0.0),
        "opi_seconds": process["opi_metrics"].get("execution_time_seconds", 0.0),
        "custom_governance_seconds": process["custom_governance_checks"].get(
            "execution_time_seconds", 0.0
        ),
        "batfish_seconds": batfish_seconds,
        "aggregation_seconds": aggregation_seconds,
        "summary_seconds": summary_seconds,
        "benchmark_seconds": benchmark_seconds,
        "total_seconds": total_seconds,
    }

    report: dict[str, Any] = {
        "schema_version": "1.3",
        "dataset_id": normalized.manifest.get("dataset_id"),
        "synthetic": bool(normalized.manifest.get("synthetic", False)),
        "assessment_date": normalized.manifest["assessment_date"],
        "input_directory": _portable_path(normalized.directory),
        "validation": {"status": "passed"},
        "execution_provenance": execution_provenance,
        "execution_timings_seconds": execution_timings,
        "timing_interpretation": summarize_execution_timings(
            execution_timings, is_offline_refresh=False
        ),
        "summary": {
            "inventory": inventory,
            "findings": findings_summary,
            "usage_telemetry": duckdb_telemetry,
            "obsolete_references": obsolete_references,
            "temporary_rules": temporary_rules,
            "governance": governance_summary,
            "assessment_coverage": coverage_matrix,
            "engine_availability": engine_availability,
        },
        "engines": {
            "batfish": {
                k: v for k, v in batfish_result.items() if k != "findings"
            },
            "mangle": mangle,
            "duckdb_telemetry": duckdb_telemetry,
            "opi": process["opi_metrics"],
            "custom_governance": process["custom_governance_checks"],
        },
        "findings": findings,
        "batfish": batfish_result,
    }
    if benchmark_result is not None:
        report["benchmark"] = benchmark_result
    return report
