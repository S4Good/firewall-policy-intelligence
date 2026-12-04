"""Genuine Open Process Intelligence metrics plus separate policy checks."""

from __future__ import annotations

import time
from dataclasses import asdict
from datetime import timedelta
from typing import Any

import pandas as pd
from opi.analytics import analyze_bottlenecks, analyze_performance, discover_variants
from opi.discovery import discover_process

from fpi.ingestion.dataset import DatasetBundle


def analyze_change_process(
    bundle: DatasetBundle,
    review_sla_days: int = 30,
    rule_review_interval_days: int = 180,
) -> dict[str, Any]:
    if review_sla_days < 0:
        raise ValueError("review_sla_days must be non-negative")
    if rule_review_interval_days < 0:
        raise ValueError("rule_review_interval_days must be non-negative")
    events = bundle.events[
        ["case_id", "activity", "timestamp", "firewall_id", "rule_id", "event_id"]
    ].copy()
    if events.empty:
        raise ValueError("Change-event log contains no events")

    opi_start = time.perf_counter()
    graph = discover_process(
        events,
        case_id="case_id",
        activity="activity",
        timestamp="timestamp",
    )
    variants = discover_variants(
        events,
        case_id="case_id",
        activity="activity",
        timestamp="timestamp",
    )
    performance = analyze_performance(
        events,
        case_id="case_id",
        activity="activity",
        timestamp="timestamp",
    )
    bottlenecks = analyze_bottlenecks(
        events,
        case_id="case_id",
        activity="activity",
        timestamp="timestamp",
    )
    opi_elapsed = round(time.perf_counter() - opi_start, 6)
    opi_result = {
        "engine": "Open Process Intelligence",
        "version": "0.1.0",
        "status": "completed",
        "execution_time_seconds": opi_elapsed,
        "case_count": int(graph.case_count),
        "event_count": int(graph.event_count),
        "activity_count": int(graph.activity_count),
        "directly_follows": [
            {"source": source, "target": target, "frequency": int(count)}
            for (source, target), count in sorted(graph.transitions.items())
        ],
        "start_activities": dict(sorted(graph.start_activities.items())),
        "end_activities": dict(sorted(graph.end_activities.items())),
        "variants": [
            {
                "activities": list(variant.activities),
                "case_count": variant.case_count,
                "percentage": variant.percentage,
            }
            for variant in variants
        ],
        "throughput_seconds": asdict(performance),
        "bottlenecks": [asdict(item) for item in bottlenecks],
    }
    gov_start = time.perf_counter()
    governance = _governance_checks(
        events,
        bundle.rules,
        bundle.manifest["assessment_date"],
        review_sla_days,
        rule_review_interval_days,
    )
    gov_elapsed = round(time.perf_counter() - gov_start, 6)
    return {
        "opi_metrics": opi_result,
        "custom_governance_checks": {
            "origin": "FPI deterministic policy checks (not OPI findings)",
            "status": "completed",
            "execution_time_seconds": gov_elapsed,
            "review_sla_days": review_sla_days,
            **governance,
        },
    }


def _governance_checks(
    events: pd.DataFrame,
    rules: pd.DataFrame,
    assessment_date: Any,
    review_sla_days: int,
    rule_review_interval_days: int,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    ordered = events.sort_values(["case_id", "timestamp", "event_id"], kind="stable")
    for case_id, group in ordered.groupby("case_id", sort=True):
        activity = group["activity"].astype(str).tolist()
        if "change_implemented_without_approval" in activity:
            event = group[group["activity"].eq("change_implemented_without_approval")].iloc[0]
            violations.append(
                {
                    "finding_id": f"GOV-MISSING-APPROVAL-{case_id}",
                    "case_id": str(case_id),
                    "rule_id": str(event["rule_id"]),
                    "status": "confirmed",
                    "evidence_event_id": str(event["event_id"]),
                    "reason": "Change log explicitly records implementation without approval.",
                }
            )

        implementations = group[
            group["activity"].isin(["change_implemented", "change_implemented_without_approval"])
        ]
        reviews = group[group["activity"].eq("review_completed")]
        if implementations.empty or reviews.empty:
            continue
        implementation_time = implementations["timestamp"].max()
        review_candidates = reviews[reviews["timestamp"] >= implementation_time]
        if review_candidates.empty:
            continue
        review = review_candidates.iloc[0]
        elapsed_days = (review["timestamp"] - implementation_time).total_seconds() / 86400
        if elapsed_days > review_sla_days:
            violations.append(
                {
                    "finding_id": f"GOV-OVERDUE-REVIEW-{case_id}",
                    "case_id": str(case_id),
                    "rule_id": str(review["rule_id"]),
                    "status": "confirmed",
                    "evidence_event_id": str(review["event_id"]),
                    "elapsed_days": elapsed_days,
                    "reason": "Review occurred after the configured review SLA.",
                }
            )
    stale_before = assessment_date - timedelta(days=rule_review_interval_days)
    for rule in rules.to_dict("records"):
        rule_id = str(rule["rule_id"])
        missing_fields = [
            field for field in ("owner", "business_justification") if not str(rule[field]).strip()
        ]
        if missing_fields:
            violations.append(
                {
                    "finding_id": f"GOV-MISSING-METADATA-{rule_id}",
                    "case_id": None,
                    "rule_id": rule_id,
                    "status": "confirmed",
                    "evidence_fields": missing_fields,
                    "reason": "Required ownership or business justification is missing.",
                }
            )
        review_date = rule["last_review_date"]
        if pd.notna(review_date) and review_date < stale_before:
            violations.append(
                {
                    "finding_id": f"GOV-STALE-REVIEW-{rule_id}",
                    "case_id": None,
                    "rule_id": rule_id,
                    "status": "confirmed",
                    "last_review_date": review_date.isoformat(),
                    "reason": "Rule review date exceeds the configured review interval.",
                }
            )
    return {
        "violation_count": len(violations),
        "violations": violations,
        "rule_review_interval_days": rule_review_interval_days,
    }
