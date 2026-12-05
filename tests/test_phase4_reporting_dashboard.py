"""Tests for Phase 4 reporting, dashboard data prep, findings aggregation, and engine status."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pandas as pd

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE, inspect_snapshot_manifest
from fpi.findings import aggregate_findings, summarize_findings
from fpi.ingestion.dataset import DatasetBundle
from fpi.ingestion.telemetry import analyze_usage_telemetry_duckdb
from fpi.reporting import (
    render_findings_csv,
    render_html_report,
    render_markdown_report,
    write_findings_csv,
    write_html_report,
    write_markdown_report,
)
from fpi.visualization.dashboard_data import (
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
    opi_bottlenecks_figure,
    opi_dfg_figure,
    opi_variants_figure,
    prepare_change_lifecycle_frame,
    prepare_declared_zone_flows,
    prepare_findings_frame,
    prepare_rule_explorer_frame,
)


def _sample_bundle(tmp_path: Path) -> DatasetBundle:
    firewalls = pd.DataFrame(
        [
            {
                "firewall_id": "FW-01",
                "name": "Perimeter Firewall",
                "location": "Dresden",
                "vendor": "Cisco",
                "platform": "IOS",
                "environment": "synthetic",
                "enabled": True,
            },
            {
                "firewall_id": "FW-02",
                "name": "Internal Firewall",
                "location": "Dresden",
                "vendor": "Cisco",
                "platform": "IOS",
                "environment": "synthetic",
                "enabled": True,
            },
        ]
    )
    rules = pd.DataFrame(
        [
            {
                "rule_id": "R-001",
                "firewall_id": "FW-01",
                "acl_id": "FW-01-IN",
                "direction": "inbound",
                "sequence_number": 10,
                "source_cidr": "10.10.0.0/24",
                "destination_cidr": "10.20.0.0/24",
                "protocol": "tcp",
                "destination_port_start": 443,
                "destination_port_end": 443,
                "action": "permit",
                "enabled": True,
                "business_justification": "HTTPS access",
                "application_id": "APP-01",
                "owner": "Team-01",
                "created_date": date(2025, 1, 1),
                "last_review_date": date(2026, 6, 1),
                "temporary": False,
                "expiration_date": pd.NaT,
                "security_policy_id": "",
            },
            {
                "rule_id": "R-002",
                "firewall_id": "FW-02",
                "acl_id": "FW-02-IN",
                "direction": "inbound",
                "sequence_number": 20,
                "source_cidr": "10.10.1.0/24",
                "destination_cidr": "10.20.1.0/24",
                "protocol": "tcp",
                "destination_port_start": 8080,
                "destination_port_end": 8080,
                "action": "permit",
                "enabled": True,
                "business_justification": "Legacy archive access",
                "application_id": "APP-13",
                "owner": "Team-13",
                "created_date": date(2025, 1, 1),
                "last_review_date": date(2026, 10, 1),
                "temporary": True,
                "expiration_date": date(2026, 11, 30),
                "security_policy_id": "",
            },
        ]
    )
    zones = pd.DataFrame(
        [
            {
                "zone_id": "EMPLOYEE",
                "name": "Employee",
                "cidr": "10.10.0.0/16",
                "trust_level": "medium",
                "description": "Employee zone",
            },
            {
                "zone_id": "SERVER",
                "name": "Server",
                "cidr": "10.20.0.0/16",
                "trust_level": "high",
                "description": "Server zone",
            },
        ]
    )
    topology = {
        "schema_version": "1.0",
        "nodes": [
            {"node_id": "FW-01", "node_type": "firewall", "name": "Perimeter Firewall"},
            {"node_id": "FW-02", "node_type": "firewall", "name": "Internal Firewall"},
            {"node_id": "EMPLOYEE", "node_type": "zone", "name": "Employee"},
            {"node_id": "SERVER", "node_type": "zone", "name": "Server"},
        ],
        "links": [
            {
                "link_id": "L1",
                "source_id": "EMPLOYEE",
                "target_id": "FW-01",
                "relationship": "connected_to",
            },
            {
                "link_id": "L2",
                "source_id": "FW-01",
                "target_id": "SERVER",
                "relationship": "connected_to",
            },
        ],
    }
    assets = pd.DataFrame(
        [
            {
                "asset_id": "ASSET-0001",
                "name": "host-1",
                "zone_id": "EMPLOYEE",
                "cidr": "10.10.0.10/32",
                "application_id": "APP-01",
                "owner": "Team-01",
                "criticality": "medium",
                "status": "active",
            },
            {
                "asset_id": "ASSET-0013",
                "name": "host-13",
                "zone_id": "SERVER",
                "cidr": "10.20.0.13/32",
                "application_id": "APP-13",
                "owner": "Team-13",
                "criticality": "low",
                "status": "decommissioned",
            },
        ]
    )
    applications = pd.DataFrame(
        [
            {
                "application_id": "APP-01",
                "name": "Portal",
                "owner": "Team-01",
                "criticality": "medium",
                "data_classification": "internal",
                "status": "active",
            },
            {
                "application_id": "APP-13",
                "name": "Retired Archive",
                "owner": "Team-13",
                "criticality": "low",
                "data_classification": "internal",
                "status": "retired",
            },
        ]
    )
    usage = pd.DataFrame(
        [
            {
                "record_id": "U-1",
                "rule_id": "R-001",
                "firewall_id": "FW-01",
                "observation_date": date(2026, 12, 3),
                "hits": 0,
                "telemetry_status": "complete",
            },
            {
                "record_id": "U-2",
                "rule_id": "R-001",
                "firewall_id": "FW-01",
                "observation_date": date(2026, 12, 4),
                "hits": 0,
                "telemetry_status": "complete",
            },
            {
                "record_id": "U-3",
                "rule_id": "R-002",
                "firewall_id": "FW-02",
                "observation_date": date(2026, 12, 3),
                "hits": 12,
                "telemetry_status": "complete",
            },
            {
                "record_id": "U-4",
                "rule_id": "R-002",
                "firewall_id": "FW-02",
                "observation_date": date(2026, 12, 4),
                "hits": pd.NA,
                "telemetry_status": "missing",
            },
        ]
    )
    events = pd.DataFrame(
        [
            {
                "event_id": "E-1",
                "case_id": "CHG-00001",
                "activity": "request_submitted",
                "timestamp": datetime(2026, 11, 1, tzinfo=UTC),
                "resource": "firewall_rule",
                "firewall_id": "FW-01",
                "rule_id": "R-001",
            },
            {
                "event_id": "E-2",
                "case_id": "CHG-00001",
                "activity": "change_implemented_without_approval",
                "timestamp": datetime(2026, 11, 2, tzinfo=UTC),
                "resource": "firewall_rule",
                "firewall_id": "FW-01",
                "rule_id": "R-001",
            },
            {
                "event_id": "E-3",
                "case_id": "CHG-00001",
                "activity": "review_completed",
                "timestamp": datetime(2026, 11, 5, tzinfo=UTC),
                "resource": "firewall_rule",
                "firewall_id": "FW-01",
                "rule_id": "R-001",
            },
        ]
    )
    return DatasetBundle(
        directory=tmp_path,
        firewalls=firewalls,
        rules=rules,
        zones=zones,
        topology=topology,
        assets=assets,
        applications=applications,
        policies={"schema_version": "1.0", "policies": []},
        usage=usage,
        events=events,
        manifest={
            "dataset_id": "unit-test",
            "synthetic": True,
            "assessment_date": date(2026, 12, 4),
            "observation_days": 2,
        },
    )


def _sample_report(bundle: DatasetBundle) -> dict[str, Any]:
    mangle = {
        "engine": "Google Mangle via codeberg.org/TauCeti/mangle-go",
        "engine_version": "0.7.0",
        "analysis_status": "completed",
        "execution_time_seconds": 0.42,
        "findings": [
            {
                "finding_id": "FIND-P06-R-001",
                "category_id": "P06",
                "status": "candidate",
                "severity": "medium",
                "confidence": 0.55,
                "subject_ids": ["R-001"],
                "summary": "Complete usage window contains zero observed hits.",
                "evidence": [
                    {"kind": "mangle_edb_fact", "fact": 'usage_observation("R-001", 2, 2, 0)'}
                ],
                "proof": 'unused_rule_candidate("R-001", 2, 0) by rule ...',
                "source_engine": "mangle-go",
            },
            {
                "finding_id": "FIND-P08-R-002",
                "category_id": "P08",
                "status": "candidate",
                "severity": "medium",
                "confidence": 0.65,
                "subject_ids": ["R-002"],
                "summary": "Rule references an application marked retired.",
                "evidence": [
                    {"kind": "mangle_edb_fact", "fact": 'application_status("APP-13", "retired")'}
                ],
                "proof": 'obsolete_rule_candidate("R-002", "APP-13") by rule ...',
                "source_engine": "mangle-go",
            },
            {
                "finding_id": "FIND-P11-R-002",
                "category_id": "P11",
                "status": "confirmed",
                "severity": "high",
                "confidence": 0.95,
                "subject_ids": ["R-002"],
                "summary": "Temporary rule expiry date precedes the assessment date.",
                "evidence": [
                    {"kind": "mangle_edb_fact", "fact": 'temporary_rule_expiry("R-002", 739950)'}
                ],
                "proof": 'expired_temporary_rule("R-002", 739950) by rule ...',
                "source_engine": "mangle-go",
            },
        ],
    }
    process = {
        "opi_metrics": {
            "engine": "Open Process Intelligence",
            "version": "0.1.0",
            "status": "completed",
            "execution_time_seconds": 0.05,
            "case_count": 1,
            "event_count": 3,
            "activity_count": 3,
            "directly_follows": [
                {
                    "source": "request_submitted",
                    "target": "change_implemented_without_approval",
                    "frequency": 1,
                },
                {
                    "source": "change_implemented_without_approval",
                    "target": "review_completed",
                    "frequency": 1,
                },
            ],
            "start_activities": {"request_submitted": 1},
            "end_activities": {"review_completed": 1},
            "variants": [
                {
                    "activities": [
                        "request_submitted",
                        "change_implemented_without_approval",
                        "review_completed",
                    ],
                    "case_count": 1,
                    "percentage": 100.0,
                }
            ],
            "throughput_seconds": {
                "case_count": 1,
                "mean_seconds": 345600.0,
                "median_seconds": 345600.0,
                "min_seconds": 345600.0,
                "max_seconds": 345600.0,
                "p90_seconds": 345600.0,
                "p95_seconds": 345600.0,
                "total_seconds": 345600.0,
            },
            "bottlenecks": [
                {
                    "source_activity": "change_implemented_without_approval",
                    "target_activity": "review_completed",
                    "frequency": 1,
                    "mean_seconds": 259200.0,
                    "median_seconds": 259200.0,
                    "max_seconds": 259200.0,
                    "p90_seconds": 259200.0,
                    "total_seconds": 259200.0,
                }
            ],
        },
        "custom_governance_checks": {
            "origin": "FPI deterministic policy checks (not OPI findings)",
            "status": "completed",
            "execution_time_seconds": 0.02,
            "review_sla_days": 30,
            "rule_review_interval_days": 180,
            "violation_count": 1,
            "violations": [
                {
                    "finding_id": "GOV-MISSING-APPROVAL-CHG-00001",
                    "case_id": "CHG-00001",
                    "rule_id": "R-001",
                    "status": "confirmed",
                    "evidence_event_id": "E-2",
                    "reason": "Change log explicitly records implementation without approval.",
                }
            ],
        },
    }
    findings = aggregate_findings(mangle, process, rules=bundle.rules)
    findings_summary = summarize_findings(findings, bundle.rules, bundle.firewalls)
    batfish = {
        "engine": "pybatfish",
        "status": "unavailable",
        "analysis_status": "not_run",
        "display_status": BATFISH_UNAVAILABLE_MESSAGE,
        "execution_time_seconds": 1.5,
        "snapshot_validation": {
            "snapshot_directory": str(bundle.directory),
            "config_file_count": 2,
            "verification_status": "unverified",
            "interface_attachment": "not_modelled_or_exported",
            "default_action": "deny",
            "unsupported_cases": [{"rule_id": "R-002", "reason": "temporary_expiry"}],
        },
    }
    return {
        "schema_version": "1.1",
        "dataset_id": "unit-test",
        "synthetic": True,
        "assessment_date": "2026-12-04",
        "input_directory": str(bundle.directory),
        "validation": {"status": "passed"},
        "execution_timings_seconds": {
            "ingestion_seconds": 0.01,
            "validation_seconds": 0.01,
            "normalization_seconds": 0.01,
            "mangle_seconds": 0.42,
            "opi_seconds": 0.05,
            "custom_governance_seconds": 0.02,
            "batfish_seconds": 1.5,
            "aggregation_seconds": 0.001,
            "summary_seconds": 0.005,
            "benchmark_seconds": 0.0,
            "total_seconds": 2.026,
        },
        "summary": {
            "inventory": {
                "firewalls": 2,
                "firewall_rules": 2,
                "enabled_rules": 2,
                "disabled_rules": 0,
                "temporary_rules": 1,
                "network_zones": 2,
                "applications": 2,
                "active_applications": 1,
                "retired_applications": 1,
                "assets": 2,
                "active_assets": 1,
                "decommissioned_assets": 1,
                "change_requests": 1,
                "change_events": 3,
                "usage_records": 4,
                "observation_days": 2,
            },
            "findings": findings_summary,
            "usage_telemetry": {
                "observation_days": 2,
                "total_records": 4,
                "complete_records": 3,
                "missing_records": 1,
                "record_completeness_pct": 75.0,
                "rules_with_complete_telemetry": 1,
                "rules_with_partial_telemetry": 1,
                "rules_with_no_telemetry": 0,
                "rule_completeness_pct": 50.0,
                "rules_with_complete_zero_hits_count": 1,
                "rules_with_complete_zero_hits": ["R-001"],
                "total_observed_hits": 12,
            },
            "obsolete_references": {
                "retired_applications_count": 1,
                "retired_applications": [
                    {"application_id": "APP-13", "name": "Retired Archive", "status": "retired"}
                ],
                "decommissioned_assets_count": 1,
                "decommissioned_assets": [
                    {
                        "asset_id": "ASSET-0013",
                        "zone_id": "SERVER",
                        "cidr": "10.20.0.13/32",
                        "application_id": "APP-13",
                        "status": "decommissioned",
                    }
                ],
                "rules_referencing_retired_applications_count": 1,
                "rules_referencing_retired_applications": ["R-002"],
                "retired_application_rules_with_observed_hits_count": 1,
                "retired_application_rules_total_observed_hits": 12,
                "rules_exact_cidr_match_decommissioned_asset_count": 0,
                "rules_exact_cidr_match_decommissioned_asset": [],
                "rules_broad_cidr_covering_decommissioned_asset_count": 1,
                "rules_broad_cidr_covering_decommissioned_asset_pairs": 1,
                "note": "Broad CIDR overlaps do not imply obsolescence.",
            },
            "temporary_rules": {
                "total_temporary_rules": 1,
                "expired_count": 1,
                "active_in_date_count": 0,
                "approved_in_date_exception_count": 0,
                "details": [
                    {
                        "rule_id": "R-002",
                        "firewall_id": "FW-02",
                        "enabled": True,
                        "expiration_date": "2026-11-30",
                        "expired": True,
                        "approved_in_date_exception": False,
                        "owner": "Team-13",
                        "business_justification": "Legacy archive access",
                    }
                ],
            },
            "governance": {
                "origin": "FPI deterministic policy checks (not OPI findings)",
                "total_violations": 1,
                "unique_rules_with_violations": 1,
                "by_reason": {
                    "Change log explicitly records implementation without approval.": 1
                },
                "review_sla_days": 30,
                "rule_review_interval_days": 180,
                "rule_last_review_date_distribution": {"2026-06-01": 1, "2026-10-01": 1},
            },
            "assessment_coverage": [
                {
                    "category_id": "P06",
                    "title": "Unused rules",
                    "execution_state": "executed",
                    "engine": "mangle-go",
                    "finding_count": 1,
                    "confirmed": 0,
                    "candidate": 1,
                    "unknown": 0,
                    "intentional_exception": 0,
                    "detail": "Complete-window zero-hit candidate.",
                },
                {
                    "category_id": "P03",
                    "title": "Fully shadowed rules",
                    "execution_state": "unavailable",
                    "engine": "pybatfish (unavailable)",
                    "finding_count": None,
                    "confirmed": None,
                    "candidate": None,
                    "unknown": None,
                    "intentional_exception": None,
                    "detail": BATFISH_UNAVAILABLE_MESSAGE,
                },
            ],
            "engine_availability": [
                {
                    "engine_id": "mangle-go",
                    "name": "Google Mangle",
                    "version": "0.7.0",
                    "status": "available",
                    "analysis_status": "completed",
                    "execution_time_seconds": 0.42,
                    "scope": "Declarative policy reasoning.",
                },
                {
                    "engine_id": "pybatfish",
                    "name": "Pybatfish (Local Backend)",
                    "version": "2026.9.17.3748",
                    "status": "unavailable",
                    "analysis_status": "not_run",
                    "display_status": BATFISH_UNAVAILABLE_MESSAGE,
                    "execution_time_seconds": 1.5,
                    "scope": "Packet-space reachability.",
                },
            ],
        },
        "engines": {
            "mangle": mangle,
            "opi": process["opi_metrics"],
            "custom_governance": process["custom_governance_checks"],
        },
        "findings": findings,
        "batfish": batfish,
    }


def test_findings_aggregation_and_summary_preserve_evidence(tmp_path: Path) -> None:
    bundle = _sample_bundle(tmp_path)
    report = _sample_report(bundle)
    findings = report["findings"]

    assert len(findings) == 4
    p06 = next(item for item in findings if item["category_id"] == "P06")
    assert p06["status"] == "candidate"
    assert p06["firewall_ids"] == ["FW-01"]
    assert p06["recommended_review"]
    assert p06["verification_requirements"]
    assert "unused_rule_candidate" in p06["proof"]

    summary = report["summary"]["findings"]
    assert summary["total_findings"] == 4
    assert summary["by_status"]["confirmed"] == 2
    assert summary["by_status"]["candidate"] == 2
    assert summary["unique_affected_rules"] == 2
    fw_counts = {item["firewall_id"]: item["total_findings"] for item in summary["by_firewall"]}
    assert fw_counts == {"FW-01": 2, "FW-02": 2}


def test_report_generation_csv_markdown_and_standalone_html(tmp_path: Path) -> None:
    bundle = _sample_bundle(tmp_path)
    report = _sample_report(bundle)

    csv_text = render_findings_csv(report["findings"])
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 4
    assert rows[0]["finding_id"] == "FIND-P06-R-001"
    assert rows[0]["has_mangle_proof"] == "true"

    md_text = render_markdown_report(report)
    assert "Nexora GmbH" in md_text
    assert "fictional enterprise" in md_text.lower()
    assert BATFISH_UNAVAILABLE_MESSAGE in md_text
    assert "No accuracy claim is made for unlabeled enterprise records" in md_text
    assert "unused_rule_candidate" in md_text

    html_text = render_html_report(report)
    assert html_text.startswith("<!DOCTYPE html>")
    assert "Nexora GmbH" in html_text
    assert "fictional enterprise" in html_text.lower()
    assert BATFISH_UNAVAILABLE_MESSAGE in html_text
    assert "http://" not in html_text and "https://" not in html_text

    write_findings_csv(report["findings"], tmp_path / "findings.csv")
    write_markdown_report(report, tmp_path / "assessment.md")
    write_html_report(report, tmp_path / "assessment.html")
    assert (tmp_path / "findings.csv").is_file()
    assert (tmp_path / "assessment.md").is_file()
    assert (tmp_path / "assessment.html").is_file()


def test_dashboard_data_preparation_and_plotly_builders(tmp_path: Path) -> None:
    bundle = _sample_bundle(tmp_path)
    report = _sample_report(bundle)

    rules_df = prepare_rule_explorer_frame(bundle, report["findings"])
    assert len(rules_df) == 2
    r1 = rules_df[rules_df["rule_id"] == "R-001"].iloc[0]
    assert r1["telemetry_state"] == "complete"
    assert r1["total_hits"] == 0
    assert r1["highest_status"] == "confirmed"

    filtered_rules = filter_rules_frame(
        rules_df,
        search_query="APP-13",
        categories=["P08"],
        temporary_only=True,
    )
    assert list(filtered_rules["rule_id"]) == ["R-002"]

    rule_actions = {"R-001": "permit", "R-002": "permit"}
    findings_df = prepare_findings_frame(report["findings"], rule_actions=rule_actions)
    assert len(findings_df) == 4
    assert list(findings_df.columns) == [
        "ID",
        "Cat",
        "Category",
        "Status",
        "Severity",
        "Rules",
        "FW",
        "Action",
        "Engine",
        "Evidence",
    ]
    assert set(findings_df["Evidence"]) == {"Mangle proof", "Change-log event"}
    filtered_f = filter_findings(
        report["findings"],
        categories=["P08"],
        statuses=["candidate"],
        actions=["permit"],
        rule_actions=rule_actions,
    )
    assert [item["finding_id"] for item in filtered_f] == ["FIND-P08-R-002"]

    zone_flows = prepare_declared_zone_flows(bundle)
    assert set(zone_flows["verification_basis"]) == {"declared_policy_configuration_only"}
    assert set(zone_flows["source_zone"]) == {"EMPLOYEE"}
    assert set(zone_flows["destination_zone"]) == {"SERVER"}

    lifecycle = prepare_change_lifecycle_frame(bundle)
    assert len(lifecycle) == 1
    assert bool(lifecycle.iloc[0]["unapproved_implementation"]) is True

    # Ensure every Plotly figure builds cleanly on linear scales with SF Mono typography
    figures = [
        findings_by_category_figure(report["findings"]),
        assessment_coverage_figure(report["summary"]["assessment_coverage"]),
        findings_by_firewall_figure(report["summary"]["findings"]["by_firewall"]),
        engine_timings_figure(report["execution_timings_seconds"]),
        declared_topology_figure(bundle.topology, bundle.zones, bundle.firewalls, bundle.assets),
        declared_zone_matrix_figure(zone_flows),
        opi_dfg_figure(report["engines"]["opi"]),
        opi_variants_figure(report["engines"]["opi"]),
        opi_bottlenecks_figure(report["engines"]["opi"]),
        change_throughput_histogram(lifecycle),
    ]
    for fig in figures:
        assert fig.data
        assert "SF Mono" in str(fig.layout.font.family)
        assert fig.layout.xaxis.type != "log"
        assert fig.layout.yaxis.type != "log"


def test_engine_availability_and_batfish_snapshot_manifest(tmp_path: Path) -> None:
    bundle = _sample_bundle(tmp_path)
    report = _sample_report(bundle)

    # Snapshot manifest inspection without Batfish backend
    snap_dir = tmp_path / "snap"
    snap_dir.mkdir()
    (snap_dir / "FW-01.cfg").write_text("! unverified\n", encoding="utf-8")
    (snap_dir / "export_manifest.json").write_text(
        json.dumps(
            {
                "dataset_id": "unit-test",
                "export_format": "cisco_ios_extended_acl",
                "verification_status": "unverified",
                "default_action": "deny",
                "interface_attachment": "not_modelled_or_exported",
                "exported_files": ["FW-01.cfg"],
                "unsupported_cases": [{"rule_id": "R-002", "reason": "temporary"}],
            }
        ),
        encoding="utf-8",
    )
    manifest = inspect_snapshot_manifest(snap_dir)
    assert manifest["verification_status"] == "unverified"
    assert manifest["config_file_count"] == 1
    assert len(manifest["unsupported_cases"]) == 1

    # Engine availability must never claim Batfish ran when unavailable
    rows = build_engine_availability_table(
        report,
        live_batfish_status={"status": "unavailable", "endpoint": "localhost:9996"},
    )
    bf = next(item for item in rows if item["engine_id"] == "pybatfish")
    assert bf["display_status"] == BATFISH_UNAVAILABLE_MESSAGE
    assert bf["analysis_status"] == "not_run"

    # Unexecuted coverage entries must keep None counts (never 0 as a pass)
    p03 = next(c for c in report["summary"]["assessment_coverage"] if c["category_id"] == "P03")
    assert p03["finding_count"] is None
    assert BATFISH_UNAVAILABLE_MESSAGE in p03["detail"]


def test_streamlit_dashboard_renders_pages_cleanly(tmp_path: Path, monkeypatch: Any) -> None:
    from streamlit.testing.v1 import AppTest

    bundle = _sample_bundle(tmp_path)
    report = _sample_report(bundle)
    report_path = tmp_path / "assessment.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setenv("FPI_ENTERPRISE_REPORT", str(report_path))
    monkeypatch.setenv("FPI_REFERENCE_BENCHMARK", str(tmp_path / "missing_benchmark.json"))

    app_path = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=20)
    at.run()
    assert not at.exception
    # Primary Overview displays 4 top-level KPIs (plus secondary metrics inside expander)
    metric_labels = [m.label for m in at.metric[:4]]
    assert metric_labels == [
        "Firewalls", "Rules", "Confirmed rule/policy findings", "Rule/policy candidates"
    ]
    assert any("Partial assessment" in md.value for md in at.markdown)

    for page_name in ("Findings", "Methodology"):
        at.radio[0].set_value(page_name).run()
        assert not at.exception


def test_duckdb_telemetry_rollup_preserves_missing_vs_zero(tmp_path: Path) -> None:
    bundle = _sample_bundle(tmp_path)
    result = analyze_usage_telemetry_duckdb(bundle)
    assert result["engine"] == "DuckDB"
    assert result["status"] == "completed"
    assert result["total_records"] == 4
    assert result["complete_records"] == 3
    assert result["missing_records"] == 1
    assert result["record_completeness_pct"] == 75.0
    assert result["rules_with_complete_telemetry"] == 1
    assert result["rules_with_partial_telemetry"] == 1
    assert result["rules_with_complete_zero_hits"] == ["R-001"]
    assert result["total_observed_hits"] == 12


def test_detection_engines_cannot_access_expected_findings() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    engine_files = [
        *(repo_root / "src" / "fpi" / "ingestion").glob("*.py"),
        *(repo_root / "src" / "fpi" / "schema").glob("*.py"),
        *(repo_root / "src" / "fpi" / "normalization").glob("*.py"),
        *(repo_root / "src" / "fpi" / "adapters").glob("*.py"),
        *(repo_root / "src" / "fpi" / "process_intelligence").glob("*.py"),
        *(repo_root / "src" / "fpi" / "findings").glob("*.py"),
        *(repo_root / "reasoning" / "mangle" / "cmd" / "fpi-mangle").glob("*.go"),
        *(repo_root / "reasoning" / "mangle" / "cmd" / "fpi-mangle").glob("*.mg"),
    ]
    for path in engine_files:
        text = path.read_text(encoding="utf-8")
        assert "expected_findings" not in text, f"Engine file references ground truth: {path}"
        assert "ground_truth" not in text, f"Engine file references ground truth: {path}"
