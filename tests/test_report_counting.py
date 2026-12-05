"""Regression checks for record/rule units, overlap and archived evidence corrections."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from pathlib import Path

import pandas as pd
import pytest

from fpi.assessment import summarize_execution_timings
from fpi.findings import summarize_findings
from fpi.reporting.csv_report import render_rule_summary_csv
from fpi.reporting.html_report import render_html_report


def _inventory() -> tuple[pd.DataFrame, pd.DataFrame]:
    rules = pd.DataFrame([
        {"rule_id": "R1", "firewall_id": "FW1"},
        {"rule_id": "R2", "firewall_id": "FW1"},
        {"rule_id": "R3", "firewall_id": "FW2"},
        {"rule_id": "R4", "firewall_id": "FW2"},
    ])
    firewalls = pd.DataFrame([{"firewall_id": "FW1"}, {"firewall_id": "FW2"}])
    return rules, firewalls


def _finding(fid: str, category: str, subjects: list[str], status: str = "confirmed") -> dict:
    return {
        "finding_id": fid, "category_id": category, "subject_ids": subjects,
        "status": status, "severity": "high", "source_engine": "fixture",
    }


def test_cross_firewall_records_are_nonadditive_and_governance_is_separate() -> None:
    rules, firewalls = _inventory()
    p10 = _finding("F10", "P10", ["R2", "R3"])
    p10["effective_rule_ids"] = ["R1", "R3"]
    result = summarize_findings([
        p10, _finding("F3", "P03", ["R2"]),
        _finding("F6", "P06", ["R2"], "candidate"),
        _finding("G1", "P12", ["R2"]), _finding("G2", "P12", ["R3"]),
    ], rules, firewalls)
    assert result["total_findings"] == 5
    assert result["aggregation"]["firewall_associations"] == 6
    assert sum(row["total_findings"] for row in result["by_firewall"]) == 6
    assert result["aggregation"]["multi_firewall_finding_ids"] == ["F10"]
    assert result["unique_subject_rules"] == 2
    assert result["unique_referenced_rules"] == 3
    assert result["domain_counts"]["rule_policy"]["by_status"]["confirmed"] == 2
    assert result["domain_counts"]["governance"]["total_records"] == 2
    rows = {r["rule_id"]: r for r in result["rule_summary"]}
    assert rows["R1"]["roles"] == ["effective_match"]
    assert rows["R2"]["roles_by_finding"]["F10"] == ["policy_subject"]
    assert rows["R3"]["finding_count"] == 2  # both P10 roles count as one record
    assert rows["R3"]["roles_by_finding"]["F10"] == ["policy_subject", "effective_match"]
    assert rows["R2"]["categories"] == ["P03", "P06", "P10", "P12"]
    csv_rows = list(csv.DictReader(io.StringIO(render_rule_summary_csv(result["rule_summary"]))))
    assert len(csv_rows) == len({row["rule_id"] for row in csv_rows}) == 3
    assert "R4" not in rows  # an unreferenced inventory row is not a finding


def test_duplicate_ids_cannot_inflate_counts_and_unknown_ids_are_visible() -> None:
    rules, firewalls = _inventory()
    finding = _finding("F1", "P06", ["missing"], "unknown")
    with pytest.raises(ValueError, match="Finding IDs"):
        summarize_findings([finding, finding], rules, firewalls)
    result = summarize_findings([finding], rules, firewalls)
    assert result["unique_referenced_rules"] == 0
    assert result["aggregation"]["unresolved_subject_ids"] == ["missing"]
    assert result["aggregation"]["records_without_firewall"] == ["F1"]


def test_highest_severity_counts_each_rule_once_within_each_domain() -> None:
    rules, firewalls = _inventory()
    first = _finding("F1", "P06", ["R1"], "candidate")
    first["severity"] = "medium"
    second = _finding("F2", "P09", ["R1"])
    second["severity"] = "critical"
    unknown = _finding("F3", "P06", ["R4"], "unknown")
    result = summarize_findings([
        first, second, unknown, _finding("G1", "P12", ["R1"])
    ], rules, firewalls)
    assert result["domain_counts"]["rule_policy"]["unique_rules_by_highest_severity"] == {
        "critical": 1
    }
    assert result["domain_counts"]["governance"]["unique_rules_by_highest_severity"] == {"high": 1}


def test_saved_enterprise_aggregation_reconciles_every_unit() -> None:
    repo = Path(__file__).resolve().parents[1]
    document = json.loads((repo / "reports/enterprise/assessment.json").read_text())
    records = document["findings"]
    assert len(records) == len({r["finding_id"] for r in records}) == 1060
    assert Counter(r["status"] for r in records) == {
        "confirmed": 986, "candidate": 43, "unknown": 29, "intentional_exception": 2
    }
    fsum = document["summary"]["findings"]
    assert fsum["domain_counts"]["rule_policy"]["total_records"] == 85
    assert fsum["domain_counts"]["rule_policy"]["unique_subject_rules"] == 75
    assert fsum["domain_counts"]["governance"]["total_records"] == 975
    assert fsum["domain_counts"]["governance"]["unique_subject_rules"] == 799
    assert fsum["aggregation"]["firewall_associations"] == 1061
    assert len(fsum["rule_summary"]) == 799
    roles = {r["rule_id"]: r for r in fsum["rule_summary"]}
    p10 = next(r for r in records if r["category_id"] == "P10")
    assert roles["ENT-R001"]["roles_by_finding"][p10["finding_id"]] == ["effective_match"]
    assert p10["evidence"][0]["firewall_a"]["policy_rule_id"] == "ENT-R016"
    assert p10["evidence"][0]["firewall_a"]["matched_rule_id"] == "ENT-R001"
    assert document["assessment_date"] == "2026-12-04"
    provenance = document["execution_provenance"]
    assert provenance["execution_mode"] == "fresh_engine_execution"
    assert provenance["new_engine_execution"] is True
    assert provenance["batfish_executed"] is True
    assert provenance["dataset_assessment_date"] == "2026-12-04"
    assert provenance["executed_at"]
    assert provenance["report_generated_at"]
    assert "report_revision" not in document


def test_saved_report_headlines_and_benchmark_remain_scoped() -> None:
    repo = Path(__file__).resolve().parents[1]
    document = json.loads((repo / "reports/enterprise/assessment.json").read_text())
    benchmark = json.loads((repo / "reports/reference/benchmark.json").read_text())["benchmark"]
    rendered = render_html_report(document, benchmark)
    assert "12/12 categories evaluated" in rendered
    assert "Batfish execution: completed" in rendered
    assert "Saved Batfish run" not in rendered
    assert "Recomputed from saved evidence" not in rendered
    assert "Batfish verified" not in rendered
    assert "10/12" in rendered
    assert "12/12" in rendered
    assert "Synthetic demonstration" in rendered
    assert "EXITS_NETWORK" in rendered
    assert "799" in rendered and "75" in rendered
    assert "rule_summary.csv" in rendered
    assert "2026-12-04" in rendered
    assert "2026-12-05" in rendered


def test_runtime_gap_includes_non_engine_pipeline_work() -> None:
    result = summarize_execution_timings({
        "batfish_seconds": 10.0, "mangle_seconds": 2.0,
        "ingestion_seconds": 0.7, "summary_seconds": 0.2, "total_seconds": 13.0,
    })
    assert result["component_seconds"] == 12.0
    assert result["other_instrumented_pipeline_seconds"] == 0.9
    assert result["remaining_overhead_seconds"] == 0.1
