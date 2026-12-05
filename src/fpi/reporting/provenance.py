"""Explicit execution-provenance metadata and consistent rendering helpers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE

EXECUTION_MODE_FRESH = "fresh_engine_execution"
EXECUTION_MODE_OFFLINE = "offline_report_refresh"
EXECUTION_MODE_UNSPECIFIED = "unspecified"


def utc_now_iso() -> str:
    """Return a UTC ISO-8601 timestamp with second precision and Z suffix."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_fresh_execution_provenance(
    *,
    dataset_assessment_date: str,
    executed_at: str,
    batfish_executed: bool,
    engines_executed: list[str],
    report_generated_at: str | None = None,
) -> dict[str, Any]:
    """Construct explicit provenance metadata for a fresh local engine execution."""
    return {
        "execution_mode": EXECUTION_MODE_FRESH,
        "new_engine_execution": True,
        "dataset_assessment_date": str(dataset_assessment_date),
        "executed_at": str(executed_at),
        "report_generated_at": str(report_generated_at or executed_at),
        "batfish_executed": bool(batfish_executed),
        "engines_executed": list(engines_executed),
        "note": (
            "Fresh local engine execution against the supplied operational dataset "
            "and Batfish snapshot."
            if batfish_executed
            else "Fresh local engine execution against the supplied operational dataset; "
            "Batfish was unavailable or not requested."
        ),
    }


def build_offline_refresh_provenance(
    *,
    dataset_assessment_date: str,
    executed_at: str | None,
    report_generated_at: str,
    revision_date: str,
    source_assessment_sha256: str,
) -> dict[str, Any]:
    """Construct explicit provenance metadata for an offline report regeneration."""
    return {
        "execution_mode": EXECUTION_MODE_OFFLINE,
        "new_engine_execution": False,
        "dataset_assessment_date": str(dataset_assessment_date),
        "executed_at": str(executed_at) if executed_at else None,
        "report_generated_at": str(report_generated_at),
        "revision_date": str(revision_date),
        "batfish_executed": False,
        "engines_executed": [],
        "source_assessment_sha256": str(source_assessment_sha256),
        "note": (
            "Recomputed from saved evidence; this is not a new Batfish scan. "
            "Saved engine statuses and timings describe the original assessment."
        ),
    }


def resolve_execution_provenance(
    report: dict[str, Any],
    *,
    report_generated_at: str | None = None,
) -> dict[str, Any]:
    """Resolve explicit execution provenance for consistent HTML, Markdown, and JSON rendering.

    Conservative by design: a fresh engine execution is claimed only when explicit
    fresh-execution metadata is present and no offline-revision flag contradicts it.
    Missing metadata never claims a fresh execution.
    """
    ep = report.get("execution_provenance")
    ep_dict = ep if isinstance(ep, dict) else {}
    rev = report.get("report_revision")
    rev_dict = rev if isinstance(rev, dict) else {}

    batfish = report.get("batfish", {})
    bf_ok = (
        isinstance(batfish, dict)
        and batfish.get("status") == "available"
        and batfish.get("analysis_status") == "parsed"
    )

    if rev_dict and rev_dict.get("new_engine_execution") is False:
        mode = EXECUTION_MODE_OFFLINE
    elif (
        ep_dict.get("execution_mode") == EXECUTION_MODE_OFFLINE
        or ep_dict.get("new_engine_execution") is False
    ):
        mode = EXECUTION_MODE_OFFLINE
    elif (
        ep_dict.get("execution_mode") == EXECUTION_MODE_FRESH
        and ep_dict.get("new_engine_execution") is True
        and bool(ep_dict.get("executed_at"))
    ):
        mode = EXECUTION_MODE_FRESH
    else:
        mode = EXECUTION_MODE_UNSPECIFIED

    dataset_assessment_date = str(
        ep_dict.get("dataset_assessment_date") or report.get("assessment_date") or "not recorded"
    )
    executed_at_raw = ep_dict.get("executed_at")
    executed_at = str(executed_at_raw) if executed_at_raw else None
    resolved_generated_at = str(
        report_generated_at
        or ep_dict.get("report_generated_at")
        or rev_dict.get("report_generated_at")
        or utc_now_iso()
    )
    revision_date = str(
        ep_dict.get("revision_date") or rev_dict.get("revision_date") or rev_dict.get("date") or ""
    )

    if mode == EXECUTION_MODE_FRESH:
        batfish_freshly_completed = bf_ok and ep_dict.get("batfish_executed") is not False
        if batfish_freshly_completed:
            batfish_label = "Batfish execution: completed"
            batfish_summary_prefix = "Batfish execution: completed"
        elif bf_ok:
            batfish_label = "Recorded Batfish run: completed (not executed in this run)"
            batfish_summary_prefix = "Recorded Batfish run: completed (not executed in this run)"
        else:
            batfish_label = BATFISH_UNAVAILABLE_MESSAGE
            batfish_summary_prefix = BATFISH_UNAVAILABLE_MESSAGE

        return {
            "mode": EXECUTION_MODE_FRESH,
            "is_fresh": True,
            "is_offline_refresh": False,
            "is_unspecified": False,
            "new_engine_execution": True,
            "batfish_ok": bf_ok,
            "batfish_freshly_completed": batfish_freshly_completed,
            "dataset_assessment_date": dataset_assessment_date,
            "executed_at": executed_at,
            "executed_at_display": executed_at or "not recorded",
            "report_generated_at": resolved_generated_at,
            "revision_date": revision_date,
            "mode_label": "Fresh local engine execution",
            "batfish_label": batfish_label,
            "batfish_summary_prefix": batfish_summary_prefix,
            "engine_table_status_header": "Execution status",
            "disclaimer": "",
            "html_header_note": "Execution provenance: fresh local engine execution.",
            "details_summary": "Engine execution, policy checks and evidence",
            "context_note": (
                "Statuses and timings reflect this assessment execution; they do not check "
                "whether backend services are running now."
            ),
            "timing_note": (
                "Timings were recorded during this assessment execution; report rendering "
                "is outside the assessment timer."
            ),
            "parse_prefix": "This execution parsed",
            "p09_trace_label": "The P09 trace",
            "p09_md_trace_label": "the modeled trace",
        }

    if mode == EXECUTION_MODE_OFFLINE:
        if bf_ok:
            batfish_label = "Saved Batfish run: completed"
            batfish_summary_prefix = "Saved Batfish run: completed"
        else:
            batfish_label = BATFISH_UNAVAILABLE_MESSAGE
            batfish_summary_prefix = BATFISH_UNAVAILABLE_MESSAGE
        header_note = (
            f"Reporting correction: {revision_date}. "
            "Recomputed from saved evidence; this is not a new Batfish scan."
            if revision_date
            else "Recomputed from saved evidence; this is not a new Batfish scan."
        )
        return {
            "mode": EXECUTION_MODE_OFFLINE,
            "is_fresh": False,
            "is_offline_refresh": True,
            "is_unspecified": False,
            "new_engine_execution": False,
            "batfish_ok": bf_ok,
            "batfish_freshly_completed": False,
            "dataset_assessment_date": dataset_assessment_date,
            "executed_at": executed_at,
            "executed_at_display": executed_at or "not recorded (archived run)",
            "report_generated_at": resolved_generated_at,
            "revision_date": revision_date,
            "mode_label": "Offline report regeneration from saved evidence",
            "batfish_label": batfish_label,
            "batfish_summary_prefix": batfish_summary_prefix,
            "engine_table_status_header": "Saved-run status",
            "disclaimer": "Recomputed from saved evidence; this is not a new Batfish scan.",
            "html_header_note": header_note,
            "details_summary": "Saved execution, policy checks and evidence",
            "context_note": (
                "This describes the saved assessment; it does not check whether the "
                "backend is running now."
            ),
            "timing_note": (
                "Saved timings describe the original run; offline report regeneration "
                "does not imply a new scan."
            ),
            "parse_prefix": "The saved run parsed",
            "p09_trace_label": "The saved P09 trace",
            "p09_md_trace_label": "the saved trace",
        }

    # Missing or incomplete execution metadata: never claim a fresh execution.
    if bf_ok:
        batfish_label = "Recorded Batfish run: completed (execution provenance unspecified)"
        batfish_summary_prefix = batfish_label
    else:
        batfish_label = BATFISH_UNAVAILABLE_MESSAGE
        batfish_summary_prefix = BATFISH_UNAVAILABLE_MESSAGE
    return {
        "mode": EXECUTION_MODE_UNSPECIFIED,
        "is_fresh": False,
        "is_offline_refresh": False,
        "is_unspecified": True,
        "new_engine_execution": False,
        "batfish_ok": bf_ok,
        "batfish_freshly_completed": False,
        "dataset_assessment_date": dataset_assessment_date,
        "executed_at": executed_at,
        "executed_at_display": executed_at or "not recorded",
        "report_generated_at": resolved_generated_at,
        "revision_date": revision_date,
        "mode_label": "Execution provenance unspecified",
        "batfish_label": batfish_label,
        "batfish_summary_prefix": batfish_summary_prefix,
        "engine_table_status_header": "Recorded status",
        "disclaimer": (
            "Execution provenance metadata is missing; this report does not claim "
            "a fresh engine execution."
        ),
        "html_header_note": (
            "Execution provenance metadata is missing; this report does not claim "
            "a fresh engine execution."
        ),
        "details_summary": "Recorded execution, policy checks and evidence",
        "context_note": (
            "Execution provenance metadata is missing from the source payload; recorded "
            "statuses do not establish a fresh execution or current backend availability."
        ),
        "timing_note": (
            "Execution provenance metadata is missing; recorded timings do not establish "
            "a fresh execution."
        ),
        "parse_prefix": "The recorded run parsed",
        "p09_trace_label": "The recorded P09 trace",
        "p09_md_trace_label": "the recorded trace",
    }
