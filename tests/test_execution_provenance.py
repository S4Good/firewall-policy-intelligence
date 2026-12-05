"""Regression tests for execution provenance across JSON, Markdown, and HTML reports."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE
from fpi.assessment import summarize_execution_timings
from fpi.reporting import (
    EXECUTION_MODE_FRESH,
    EXECUTION_MODE_OFFLINE,
    EXECUTION_MODE_UNSPECIFIED,
    build_fresh_execution_provenance,
    build_offline_refresh_provenance,
    render_html_report,
    render_json,
    render_markdown_report,
    resolve_execution_provenance,
)


def _base_report(*, batfish_available: bool = True) -> dict[str, Any]:
    repo = Path(__file__).resolve().parents[1]
    document = copy.deepcopy(
        json.loads((repo / "reports/enterprise/assessment.json").read_text(encoding="utf-8"))
    )
    document.pop("execution_provenance", None)
    document.pop("report_revision", None)
    if not batfish_available:
        document["batfish"] = {
            "engine": "pybatfish",
            "status": "unavailable",
            "analysis_status": "not_run",
            "display_status": BATFISH_UNAVAILABLE_MESSAGE,
            "execution_time_seconds": 0.0,
            "findings": [],
        }
        for engine in document["summary"]["engine_availability"]:
            if engine["engine_id"] == "pybatfish":
                engine["status"] = "unavailable"
                engine["analysis_status"] = "not_run"
                engine["display_status"] = BATFISH_UNAVAILABLE_MESSAGE
    return document


def test_fresh_batfish_execution_provenance_consistent_across_formats() -> None:
    report = _base_report(batfish_available=True)
    report["execution_provenance"] = build_fresh_execution_provenance(
        dataset_assessment_date="2026-12-04",
        executed_at="2026-12-05T18:10:00Z",
        batfish_executed=True,
        engines_executed=[
            "pybatfish",
            "mangle-go",
            "duckdb",
            "opi",
            "fpi-custom-governance-check",
        ],
        report_generated_at="2026-12-05T18:10:05Z",
    )

    resolved = resolve_execution_provenance(report)
    assert resolved["mode"] == EXECUTION_MODE_FRESH
    assert resolved["is_fresh"] is True
    assert resolved["batfish_label"] == "Batfish execution: completed"
    assert resolved["dataset_assessment_date"] == "2026-12-04"
    assert resolved["executed_at"] == "2026-12-05T18:10:00Z"
    assert resolved["report_generated_at"] == "2026-12-05T18:10:05Z"

    json_doc = json.loads(render_json(report))
    assert json_doc["execution_provenance"]["execution_mode"] == EXECUTION_MODE_FRESH
    assert json_doc["execution_provenance"]["new_engine_execution"] is True
    assert json_doc["execution_provenance"]["dataset_assessment_date"] == "2026-12-04"
    assert json_doc["execution_provenance"]["executed_at"] == "2026-12-05T18:10:00Z"
    assert json_doc["execution_provenance"]["report_generated_at"] == "2026-12-05T18:10:05Z"

    html_text = render_html_report(report)
    assert "Batfish execution: completed" in html_text
    assert "Saved Batfish run" not in html_text
    assert "Recomputed from saved evidence" not in html_text
    assert "Saved-run status" not in html_text
    assert "Dataset assessment date: 2026-12-04" in html_text
    assert "Engine execution: 2026-12-05T18:10:00Z" in html_text
    assert "Report generated: 2026-12-05T18:10:05Z" in html_text
    assert "Execution provenance: fresh local engine execution." in html_text

    md_text = render_markdown_report(report)
    assert "Batfish execution: completed" in md_text
    assert "Completed in saved run" not in md_text
    assert "Recomputed from saved evidence" not in md_text
    assert "`fresh_engine_execution`" in md_text
    assert "**Dataset Assessment Date:** `2026-12-04`" in md_text
    assert "**Engine Execution Timestamp (UTC):** `2026-12-05T18:10:00Z`" in md_text
    assert "**Report Generated Timestamp (UTC):** `2026-12-05T18:10:05Z`" in md_text


def test_offline_refresh_retains_saved_evidence_disclaimer() -> None:
    report = _base_report(batfish_available=True)
    report["report_revision"] = {
        "revision_date": "2026-12-05",
        "new_engine_execution": False,
        "source_assessment_sha256": "a" * 64,
    }
    report["execution_provenance"] = build_offline_refresh_provenance(
        dataset_assessment_date="2026-12-04",
        executed_at="2026-12-04T20:00:00Z",
        report_generated_at="2026-12-05T19:00:00Z",
        revision_date="2026-12-05",
        source_assessment_sha256="a" * 64,
    )

    resolved = resolve_execution_provenance(report)
    assert resolved["mode"] == EXECUTION_MODE_OFFLINE
    assert resolved["is_offline_refresh"] is True
    assert resolved["batfish_label"] == "Saved Batfish run: completed"

    html_text = render_html_report(report)
    assert "Saved Batfish run: completed" in html_text
    assert "Batfish execution: completed" not in html_text
    assert "Recomputed from saved evidence; this is not a new Batfish scan." in html_text
    assert "Dataset assessment date: 2026-12-04" in html_text
    assert "Engine execution: 2026-12-04T20:00:00Z" in html_text
    assert "Report generated: 2026-12-05T19:00:00Z" in html_text
    assert "Saved-run status" in html_text

    md_text = render_markdown_report(report)
    assert "Saved Batfish run: completed" in md_text
    assert "Batfish execution: completed" not in md_text
    assert "Recomputed from saved evidence; this is not a new Batfish scan." in md_text
    assert "`offline_report_refresh`" in md_text
    assert "**Dataset Assessment Date:** `2026-12-04`" in md_text
    assert "**Engine Execution Timestamp (UTC):** `2026-12-04T20:00:00Z`" in md_text
    assert "**Report Generated Timestamp (UTC):** `2026-12-05T19:00:00Z`" in md_text


def test_legacy_report_revision_without_execution_provenance_stays_offline() -> None:
    report = _base_report(batfish_available=True)
    report["report_revision"] = {
        "revision_date": "2026-12-05",
        "new_engine_execution": False,
    }

    resolved = resolve_execution_provenance(
        report, report_generated_at="2026-12-05T19:15:00Z"
    )
    assert resolved["mode"] == EXECUTION_MODE_OFFLINE
    assert resolved["executed_at"] is None
    assert resolved["executed_at_display"] == "not recorded (archived run)"

    html_text = render_html_report(report, report_generated_at="2026-12-05T19:15:00Z")
    assert "Saved Batfish run: completed" in html_text
    assert "Batfish execution: completed" not in html_text
    assert "Recomputed from saved evidence; this is not a new Batfish scan." in html_text
    assert "Engine execution: not recorded (archived run)" in html_text
    assert "Report generated: 2026-12-05T19:15:00Z" in html_text


def test_missing_execution_metadata_never_claims_fresh_execution() -> None:
    report = _base_report(batfish_available=True)
    resolved = resolve_execution_provenance(
        report, report_generated_at="2026-12-05T19:30:00Z"
    )
    assert resolved["mode"] == EXECUTION_MODE_UNSPECIFIED
    assert resolved["is_fresh"] is False
    assert resolved["is_unspecified"] is True
    assert resolved["batfish_label"] != "Batfish execution: completed"

    html_text = render_html_report(report, report_generated_at="2026-12-05T19:30:00Z")
    assert "Batfish execution: completed" not in html_text
    assert "fresh local engine execution" not in html_text.lower()
    assert "Execution provenance metadata is missing" in html_text
    assert "Engine execution: not recorded" in html_text
    assert "Report generated: 2026-12-05T19:30:00Z" in html_text

    md_text = render_markdown_report(report, report_generated_at="2026-12-05T19:30:00Z")
    assert "Batfish execution: completed" not in md_text
    assert "`unspecified`" in md_text
    assert "Execution provenance metadata is missing" in md_text
    assert "**Engine Execution Timestamp (UTC):** `not recorded`" in md_text
    assert "**Report Generated Timestamp (UTC):** `2026-12-05T19:30:00Z`" in md_text


def test_unavailable_batfish_in_fresh_and_offline_modes() -> None:
    fresh_unavail = _base_report(batfish_available=False)
    fresh_unavail["execution_provenance"] = build_fresh_execution_provenance(
        dataset_assessment_date="2026-12-04",
        executed_at="2026-12-05T18:20:00Z",
        batfish_executed=False,
        engines_executed=["mangle-go", "duckdb", "opi", "fpi-custom-governance-check"],
        report_generated_at="2026-12-05T18:20:02Z",
    )

    html_fresh = render_html_report(fresh_unavail)
    md_fresh = render_markdown_report(fresh_unavail)
    for rendered in (html_fresh, md_fresh):
        assert BATFISH_UNAVAILABLE_MESSAGE in rendered
        assert "Batfish execution: completed" not in rendered
        assert "Saved Batfish run: completed" not in rendered
        assert "Recomputed from saved evidence" not in rendered

    offline_unavail = _base_report(batfish_available=False)
    offline_unavail["execution_provenance"] = build_offline_refresh_provenance(
        dataset_assessment_date="2026-12-04",
        executed_at=None,
        report_generated_at="2026-12-05T18:25:00Z",
        revision_date="2026-12-05",
        source_assessment_sha256="b" * 64,
    )
    html_offline = render_html_report(offline_unavail)
    md_offline = render_markdown_report(offline_unavail)
    for rendered in (html_offline, md_offline):
        assert BATFISH_UNAVAILABLE_MESSAGE in rendered
        assert "Batfish execution: completed" not in rendered
        assert "Recomputed from saved evidence; this is not a new Batfish scan." in rendered


def test_timing_summary_distinguishes_fresh_and_offline_runs() -> None:
    timings = {"batfish_seconds": 10.0, "total_seconds": 11.0}
    fresh_note = summarize_execution_timings(timings, is_offline_refresh=False)["note"]
    offline_note = summarize_execution_timings(timings, is_offline_refresh=True)["note"]
    assert "saved-run timings" not in fresh_note.lower()
    assert "recorded during this assessment execution" in fresh_note.lower()
    assert "saved-run timings" in offline_note.lower()


def test_offline_revision_flag_overrides_stale_fresh_provenance() -> None:
    report = _base_report(batfish_available=True)
    report["execution_provenance"] = build_fresh_execution_provenance(
        dataset_assessment_date="2026-12-04",
        executed_at="2026-12-05T18:10:00Z",
        batfish_executed=True,
        engines_executed=["pybatfish"],
    )
    report["report_revision"] = {
        "revision_date": "2026-12-05",
        "new_engine_execution": False,
    }
    resolved = resolve_execution_provenance(report)
    assert resolved["mode"] == EXECUTION_MODE_OFFLINE
    assert resolved["batfish_label"] == "Saved Batfish run: completed"
    html_text = render_html_report(report)
    assert "Batfish execution: completed" not in html_text
    assert "Recomputed from saved evidence; this is not a new Batfish scan." in html_text

