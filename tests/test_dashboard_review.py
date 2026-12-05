"""Regression tests for dashboard CSS icon safety, provenance, and page semantics."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

from fpi.reporting import build_offline_refresh_provenance
from fpi.visualization.dashboard_data import (
    classify_evidence_label,
    describe_classification_basis,
    describe_process_variant,
    filter_rules_frame,
    prepare_findings_frame,
    prepare_rule_explorer_frame,
)
from tests.test_phase4_reporting_dashboard import _sample_bundle, _sample_report

REPO_ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_DIR = REPO_ROOT / "dashboard"


def _load_theme_css() -> str:
    if str(DASHBOARD_DIR) not in sys.path:
        sys.path.insert(0, str(DASHBOARD_DIR))
    import theme

    return theme.THEME_CSS


def test_theme_css_preserves_native_streamlit_icons_and_has_no_external_fonts() -> None:
    css = _load_theme_css()
    # Must not globally override span/button/icon fonts (breaks Material Symbols ligatures)
    assert "span," not in css
    assert '[class*="css"]' not in css
    assert "font-family: var(--fpi-font) !important" not in css
    assert "http://" not in css and "https://" not in css
    assert "@import" not in css
    # Sidebar horizontal scrolling prevention
    assert "overflow-x: hidden" in css


def test_rules_frame_separates_technical_and_governance_status_and_preserves_p10_roles(
    tmp_path: Path,
) -> None:
    bundle = _sample_bundle(tmp_path)
    findings = [
        {
            "finding_id": "GOV-OVERDUE-R-001",
            "category_id": "P12",
            "status": "confirmed",
            "severity": "high",
            "subject_ids": ["R-001"],
            "source_engine": "fpi-custom-governance-check",
            "evidence": [{"kind": "rule_metadata"}],
        },
        {
            "finding_id": "FIND-P10-R-002-R-003",
            "category_id": "P10",
            "status": "confirmed",
            "severity": "high",
            "subject_ids": ["R-002"],
            "subject_role": "policy_linked_rules",
            "effective_rule_ids": ["R-001", "R-002"],
            "source_engine": "pybatfish+policy-context",
            "evidence": [{"kind": "batfish_cross_firewall_test_filters"}],
        },
    ]
    df = prepare_rule_explorer_frame(bundle, findings)
    r1 = df[df["rule_id"] == "R-001"].iloc[0]
    r2 = df[df["rule_id"] == "R-002"].iloc[0]

    # R-001 has only P12 as subject (plus effective_match role on P10) — not a confirmed tech defect
    assert r1["technical_status"] == "no_finding"
    assert r1["governance_status"] == "confirmed"
    assert "effective_match" in r1["evidence_roles"]
    assert "FIND-P10-R-002-R-003" in r1["effective_match_finding_ids"]

    # R-002 is the P10 policy subject and effective match, with no governance record
    assert r2["technical_status"] == "confirmed"
    assert r2["governance_status"] == "no_finding"
    assert "policy_subject" in r2["evidence_roles"]
    assert "effective_match" in r2["evidence_roles"]
    assert "P10 · Cross-firewall inconsistencies" in r2["technical_categories"]

    # Filtering by technical confirmed must exclude governance-only R-001
    tech_confirmed = filter_rules_frame(df, technical_statuses=["confirmed"])
    assert list(tech_confirmed["rule_id"]) == ["R-002"]


def test_evidence_labels_are_engine_specific_and_never_mark_batfish_as_no_proof() -> None:
    batfish_finding = {
        "finding_id": "FIND-P09-ENT-R015",
        "category_id": "P09",
        "category_title": "Segmentation violations",
        "status": "confirmed",
        "severity": "critical",
        "confidence": 1.0,
        "subject_ids": ["ENT-R015"],
        "firewall_ids": ["FW-02"],
        "source_engine": "pybatfish+policy-context",
        "evidence": [{"kind": "batfish_modeled_reachability"}],
    }
    mangle_finding = {
        "finding_id": "FIND-P01-ENT-R001-ENT-R002",
        "category_id": "P01",
        "category_title": "Duplicate rules",
        "status": "confirmed",
        "severity": "medium",
        "confidence": 1.0,
        "subject_ids": ["ENT-R001", "ENT-R002"],
        "firewall_ids": ["FW-01"],
        "source_engine": "mangle-go",
        "proof": 'duplicate_rule("ENT-R001", "ENT-R002")',
        "evidence": [{"kind": "mangle_edb_fact"}],
    }
    gov_finding = {
        "finding_id": "GOV-OVERDUE-ENT-R001",
        "category_id": "P12",
        "category_title": "Governance failures",
        "status": "confirmed",
        "severity": "medium",
        "confidence": 0.9,
        "subject_ids": ["ENT-R001"],
        "firewall_ids": ["FW-01"],
        "source_engine": "fpi-custom-governance-check",
        "evidence": [{"kind": "rule_metadata"}],
    }

    assert classify_evidence_label(batfish_finding) == "Batfish boundary trace"
    assert classify_evidence_label(mangle_finding) == "Mangle proof"
    assert classify_evidence_label(gov_finding) == "Rule review metadata"
    assert "0.9" not in describe_classification_basis(gov_finding)
    assert "1.0" not in describe_classification_basis(batfish_finding)

    frame = prepare_findings_frame([batfish_finding, mangle_finding, gov_finding])
    assert "Proof" not in frame.columns
    assert list(frame["Evidence"]) == [
        "Batfish boundary trace",
        "Mangle proof",
        "Rule review metadata",
    ]


def test_process_variant_descriptions_are_human_readable() -> None:
    title_std, path_std = describe_process_variant(
        ["request_submitted", "approved", "change_implemented", "review_completed"]
    )
    assert "Standard approved change" in title_std
    assert "Request submitted → Approved → Change implemented → Review completed" == path_std

    title_bypass, path_bypass = describe_process_variant(
        ["request_submitted", "change_implemented_without_approval", "review_completed"]
    )
    assert "Unapproved" in title_bypass
    assert "Implemented without approval" in path_bypass

    title_rework, _ = describe_process_variant(
        [
            "request_submitted",
            "approved",
            "rework_requested",
            "resubmitted",
            "approved",
            "change_implemented",
            "review_completed",
        ]
    )
    assert "rework" in title_rework.lower()


def test_dashboard_displays_stored_provenance_for_fresh_and_offline_reports(
    tmp_path: Path, monkeypatch: Any
) -> None:
    from streamlit.testing.v1 import AppTest

    official_report_path = REPO_ROOT / "reports" / "enterprise" / "assessment.json"
    official_bench_path = REPO_ROOT / "reports" / "reference" / "benchmark.json"
    official_doc = json.loads(official_report_path.read_text(encoding="utf-8"))
    ep = official_doc["execution_provenance"]

    # 1. Official fresh stored report
    monkeypatch.setenv("FPI_ENTERPRISE_REPORT", str(official_report_path))
    monkeypatch.setenv("FPI_REFERENCE_BENCHMARK", str(official_bench_path))
    at = AppTest.from_file(str(DASHBOARD_DIR / "app.py"), default_timeout=25)
    at.run()
    assert not at.exception
    md_joined = "\n".join(m.value for m in at.markdown)
    cap_joined = "\n".join(c.value for c in at.caption)
    assert "Viewing stored assessment" in md_joined
    assert "Batfish execution: completed" in md_joined
    assert ep["dataset_assessment_date"] in md_joined
    assert ep["executed_at"] in md_joined
    assert ep["report_generated_at"] in md_joined
    assert "12/12 evaluated" in md_joined
    assert "does not execute engines" in cap_joined

    # Findings page: no raw Confidence decimal probability, prioritizes description/review
    at.radio[0].set_value("Findings").run()
    assert not at.exception
    findings_md = "\n".join(m.value for m in at.markdown)
    assert "Confidence:" not in findings_md
    assert "Problem Description" in findings_md
    assert "Recommended Human Review" in findings_md

    # Methodology page: preserves strict 10/12, detection 12/12, 2 disagreements, 0 collisions
    at.radio[0].set_value("Methodology").run()
    assert not at.exception
    meth_metrics = {m.label: m.value for m in at.metric}
    assert meth_metrics["Exact classification"] == "10/12"
    assert meth_metrics["Detection only"] == "12/12"
    assert meth_metrics["Status disagreements"] == "2"
    assert meth_metrics["Negative collisions"] == "0"

    # 2. Offline-refreshed stored report must retain saved-evidence disclaimer
    offline_doc = copy.deepcopy(official_doc)
    offline_doc["execution_provenance"] = build_offline_refresh_provenance(
        dataset_assessment_date="2026-12-04",
        executed_at="2026-12-04T19:00:00Z",
        report_generated_at="2026-12-05T19:30:00Z",
        revision_date="2026-12-05",
        source_assessment_sha256="a" * 64,
    )
    offline_path = tmp_path / "offline_assessment.json"
    offline_path.write_text(json.dumps(offline_doc), encoding="utf-8")
    monkeypatch.setenv("FPI_ENTERPRISE_REPORT", str(offline_path))
    at_off = AppTest.from_file(str(DASHBOARD_DIR / "app.py"), default_timeout=25)
    at_off.run()
    assert not at_off.exception
    off_md = "\n".join(m.value for m in at_off.markdown)
    assert "Offline refresh" in off_md
    assert "Recomputed from saved evidence; this is not a new Batfish scan." in off_md
    assert "Batfish execution: completed" not in off_md

    # 3. Report missing provenance metadata must never claim fresh execution
    bundle = _sample_bundle(tmp_path)
    missing_doc = _sample_report(bundle)
    missing_doc["batfish"]["status"] = "available"
    missing_doc["batfish"]["analysis_status"] = "parsed"
    missing_path = tmp_path / "missing_provenance.json"
    missing_path.write_text(json.dumps(missing_doc), encoding="utf-8")
    monkeypatch.setenv("FPI_ENTERPRISE_REPORT", str(missing_path))
    at_miss = AppTest.from_file(str(DASHBOARD_DIR / "app.py"), default_timeout=25)
    at_miss.run()
    assert not at_miss.exception
    miss_md = "\n".join(m.value for m in at_miss.markdown)
    assert "Batfish execution: completed" not in miss_md
    assert "Execution provenance metadata is missing" in miss_md
