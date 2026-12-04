"""Genuine DuckDB SQL telemetry analytics over normalized operational usage data."""

from __future__ import annotations

import time
from typing import Any

import duckdb
import pandas as pd

from fpi.ingestion.dataset import DatasetBundle


def analyze_usage_telemetry_duckdb(bundle: DatasetBundle) -> dict[str, Any]:
    """Compute usage telemetry completeness and zero-hit summaries using DuckDB SQL."""
    started = time.perf_counter()
    expected_days = int(bundle.manifest["observation_days"])

    usage_frame = bundle.usage[["rule_id", "firewall_id", "hits", "telemetry_status"]].copy()
    usage_frame["hits"] = pd.to_numeric(usage_frame["hits"], errors="coerce")
    rules_frame = bundle.rules[["rule_id", "firewall_id"]].copy()

    conn = duckdb.connect(database=":memory:")
    try:
        conn.register("usage_tbl", usage_frame)
        conn.register("rules_tbl", rules_frame)

        totals = conn.execute(
            """
            SELECT
                COUNT(*)::BIGINT AS total_records,
                SUM(CASE WHEN telemetry_status = 'complete' THEN 1 ELSE 0 END)::BIGINT
                    AS complete_records,
                SUM(CASE WHEN telemetry_status = 'missing' THEN 1 ELSE 0 END)::BIGINT
                    AS missing_records,
                COALESCE(
                    SUM(CASE WHEN telemetry_status = 'complete' THEN COALESCE(hits, 0) ELSE 0 END),
                    0
                )::BIGINT AS total_observed_hits
            FROM usage_tbl
            """
        ).fetchone()

        per_rule_rows = conn.execute(
            """
            SELECT
                r.rule_id,
                r.firewall_id,
                COALESCE(
                    SUM(CASE WHEN u.telemetry_status = 'complete' THEN 1 ELSE 0 END), 0
                )::BIGINT AS complete_days,
                COALESCE(
                    SUM(
                        CASE
                            WHEN u.telemetry_status = 'complete' THEN COALESCE(u.hits, 0)
                            ELSE 0
                        END
                    ),
                    0
                )::BIGINT AS total_hits
            FROM rules_tbl r
            LEFT JOIN usage_tbl u ON r.rule_id = u.rule_id
            GROUP BY r.rule_id, r.firewall_id
            ORDER BY r.rule_id
            """
        ).fetchall()

        per_fw_rows = conn.execute(
            """
            SELECT
                firewall_id,
                COUNT(*)::BIGINT AS total_records,
                SUM(CASE WHEN telemetry_status = 'complete' THEN 1 ELSE 0 END)::BIGINT
                    AS complete_records,
                COALESCE(
                    SUM(CASE WHEN telemetry_status = 'complete' THEN COALESCE(hits, 0) ELSE 0 END),
                    0
                )::BIGINT AS total_hits
            FROM usage_tbl
            GROUP BY firewall_id
            ORDER BY firewall_id
            """
        ).fetchall()
    finally:
        conn.close()

    total_records = int(totals[0] or 0) if totals else 0
    complete_records = int(totals[1] or 0) if totals else 0
    missing_records = int(totals[2] or 0) if totals else 0
    total_observed_hits = int(totals[3] or 0) if totals else 0

    complete_rules = 0
    partial_rules = 0
    missing_all_rules = 0
    complete_zero_hit_rules: list[str] = []

    for rule_id, _fw_id, comp_days, rule_hits in per_rule_rows:
        days = int(comp_days)
        if days >= expected_days:
            complete_rules += 1
            if int(rule_hits) == 0:
                complete_zero_hit_rules.append(str(rule_id))
        elif days > 0:
            partial_rules += 1
        else:
            missing_all_rules += 1

    rule_count = len(bundle.rules)
    elapsed = round(time.perf_counter() - started, 6)

    return {
        "engine": "DuckDB",
        "version": str(duckdb.__version__),
        "status": "completed",
        "execution_time_seconds": elapsed,
        "observation_days": expected_days,
        "total_records": total_records,
        "complete_records": complete_records,
        "missing_records": missing_records,
        "record_completeness_pct": round(
            (complete_records / total_records * 100.0) if total_records else 0.0, 2
        ),
        "rules_with_complete_telemetry": complete_rules,
        "rules_with_partial_telemetry": partial_rules,
        "rules_with_no_telemetry": missing_all_rules,
        "rule_completeness_pct": round(
            (complete_rules / rule_count * 100.0) if rule_count else 0.0, 2
        ),
        "rules_with_complete_zero_hits_count": len(complete_zero_hit_rules),
        "rules_with_complete_zero_hits": sorted(complete_zero_hit_rules),
        "total_observed_hits": total_observed_hits,
        "by_firewall": [
            {
                "firewall_id": str(fw_id),
                "total_records": int(rec_cnt),
                "complete_records": int(comp_cnt),
                "completeness_pct": round(
                    (int(comp_cnt) / int(rec_cnt) * 100.0) if rec_cnt else 0.0, 2
                ),
                "total_hits": int(hits_sum),
            }
            for fw_id, rec_cnt, comp_cnt, hits_sum in per_fw_rows
        ],
    }
