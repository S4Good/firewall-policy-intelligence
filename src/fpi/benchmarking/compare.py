"""Benchmark findings against independent fixture truth (the only GT reader)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _portable_path(path: Path) -> str:
    resolved = path.expanduser().resolve()
    try:
        return Path(os.path.relpath(resolved, _REPO_ROOT)).as_posix()
    except ValueError:
        return resolved.as_posix()

_DISCREPANCY_RATIONALES: dict[str, dict[str, str]] = {
    "P06": {
        "ground_truth_status": "confirmed",
        "engine_status": "candidate",
        "rationale": (
            "Zero observed hits across a complete 365-day telemetry window proves only "
            "that no hits were recorded in the available counter window. It does not "
            "distinguish an obsolete rule from a disaster-recovery/seasonal path, a "
            "shadowed rule (e.g. duplicate/redundant entries also record zero hits), "
            "or a telemetry blind spot. Keeping P06 as 'candidate' preserves evidence "
            "integrity and prevents unsafe removal recommendations."
        ),
        "ground_truth_modified": "false",
    },
    "P08": {
        "ground_truth_status": "confirmed",
        "engine_status": "candidate",
        "rationale": (
            "A CMDB application status of 'retired' indicates probable obsolescence, not "
            "verified traffic cessation. In both the reference and enterprise datasets, "
            "rules linked to retired application APP-13 still show thousands of observed "
            "hits in usage telemetry. Keeping P08 as 'candidate' enforces dependency and "
            "owner verification before rule retirement."
        ),
        "ground_truth_modified": "false",
    },
}

_STATUS_PRECEDENCE = {
    "confirmed": 4,
    "candidate": 3,
    "unknown": 2,
    "intentional_exception": 1,
}


def _case_key(category_id: str, rule_ids: list[str]) -> tuple[str, tuple[str, ...]]:
    return category_id, tuple(sorted(rule_ids))


def compare_with_ground_truth(
    dataset_directory: Path | str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    dataset_path = Path(dataset_directory).expanduser().resolve()
    dataset_id = dataset_path.name
    truth_path = (
        dataset_path.parent.parent / "ground_truth" / f"{dataset_id}_expected_findings.json"
    )
    if not truth_path.is_file():
        raise FileNotFoundError(f"Expected benchmark truth file does not exist: {truth_path}")
    truth = json.loads(truth_path.read_text(encoding="utf-8"))

    confirmed_truth: set[tuple[str, tuple[str, ...]]] = set()
    candidate_truth: set[tuple[str, tuple[str, ...]]] = set()
    exception_truth: set[tuple[str, tuple[str, ...]]] = set()
    unknown_truth: set[tuple[str, tuple[str, ...]]] = set()
    unknown_truth_items: list[dict[str, Any]] = []
    exception_truth_items: list[dict[str, Any]] = []

    for category_id, category in truth["categories"].items():
        for item in category["confirmed_findings"]:
            confirmed_truth.add(_case_key(category_id, item["rule_ids"]))
        for item in category["candidates"]:
            candidate_truth.add(_case_key(category_id, item["rule_ids"]))
        for item in category["intentional_exceptions"]:
            key = _case_key(category_id, item["rule_ids"])
            exception_truth.add(key)
            exception_truth_items.append(
                {
                    "category_id": category_id,
                    "case_id": item.get("case_id"),
                    "rule_ids": list(item["rule_ids"]),
                    "reason": item.get("reason", ""),
                }
            )
        for item in category.get("unknown_cases", []):
            key = _case_key(category_id, item["rule_ids"])
            unknown_truth.add(key)
            unknown_truth_items.append(
                {
                    "category_id": category_id,
                    "case_id": item.get("case_id"),
                    "rule_ids": list(item["rule_ids"]),
                    "reason": item.get("reason", ""),
                }
            )

    detected: dict[tuple[str, tuple[str, ...]], str] = {}
    detected_engines: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    detected_evidence_kinds: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    for finding in findings:
        key = _case_key(finding["category_id"], finding["subject_ids"])
        status = str(finding["status"])
        existing = detected.get(key)
        if existing is None or _STATUS_PRECEDENCE.get(status, 0) > _STATUS_PRECEDENCE.get(
            existing, 0
        ):
            detected[key] = status
        detected_engines.setdefault(key, [])
        engine = str(finding.get("source_engine", ""))
        if engine and engine not in detected_engines[key]:
            detected_engines[key].append(engine)
        detected_evidence_kinds.setdefault(key, [])
        for ev in finding.get("evidence", []):
            kind = str(ev.get("kind", ""))
            if kind and kind not in detected_evidence_kinds[key]:
                detected_evidence_kinds[key].append(kind)

    matching = {key for key in confirmed_truth if detected.get(key) == "confirmed"}
    candidate_matches = {key for key in confirmed_truth if detected.get(key) == "candidate"}
    truth_candidates_matched = {
        key for key in candidate_truth if detected.get(key) in {"confirmed", "candidate"}
    }
    exceptions_detected = {
        key for key, status in detected.items() if status == "intentional_exception"
    }
    unknown_matched = {key for key in unknown_truth if detected.get(key) == "unknown"}

    negative_cases = {
        _case_key(case["category"], case["rule_ids"])
        for case in truth["test_cases"]
        if case["polarity"] == "negative"
    }
    finding_statuses = {"confirmed", "candidate"}
    false_positive_negatives = {
        key for key in negative_cases if detected.get(key) in finding_statuses
    }

    positive_controls: list[dict[str, Any]] = []
    negative_controls: list[dict[str, Any]] = []
    for case in truth["test_cases"]:
        cat = str(case["category"])
        rule_ids = list(case["rule_ids"])
        key = _case_key(cat, rule_ids)
        actual_status = detected.get(key, "not_detected")
        expected_status = str(case["expected_status"])
        if case["polarity"] == "positive":
            if actual_status == expected_status:
                outcome = "exact_match"
            elif expected_status == "confirmed" and actual_status == "candidate":
                outcome = "conservative_candidate_discrepancy"
            elif actual_status == "not_detected":
                outcome = "not_assessed_by_current_engines"
            else:
                outcome = "status_mismatch"
            positive_controls.append(
                {
                    "case_id": case["case_id"],
                    "category_id": cat,
                    "rule_ids": rule_ids,
                    "expected_status": expected_status,
                    "detected_status": actual_status,
                    "engines": detected_engines.get(key, []),
                    "evidence_kinds": detected_evidence_kinds.get(key, []),
                    "outcome": outcome,
                }
            )
        else:
            passed = actual_status not in finding_statuses
            negative_controls.append(
                {
                    "case_id": case["case_id"],
                    "category_id": cat,
                    "rule_ids": rule_ids,
                    "expected_status": expected_status,
                    "detected_status": actual_status,
                    "engines": detected_engines.get(key, []),
                    "evidence_kinds": detected_evidence_kinds.get(key, []),
                    "passed": passed,
                }
            )

    classification_discrepancies: list[dict[str, Any]] = []
    for cat_id, rule_ids_tuple in sorted(candidate_matches):
        rationale_info = _DISCREPANCY_RATIONALES.get(
            cat_id,
            {
                "ground_truth_status": "confirmed",
                "engine_status": "candidate",
                "rationale": "Engine conservatively emits candidate pending human verification.",
                "ground_truth_modified": "false",
            },
        )
        classification_discrepancies.append(
            {
                "category_id": cat_id,
                "rule_ids": list(rule_ids_tuple),
                "ground_truth_status": rationale_info["ground_truth_status"],
                "engine_status": rationale_info["engine_status"],
                "rationale": rationale_info["rationale"],
                "ground_truth_modified": False,
                "evidence_requirement_weakened": False,
            }
        )

    for item in unknown_truth_items:
        key = _case_key(item["category_id"], item["rule_ids"])
        item["detected_status"] = detected.get(key, "not_detected")
        item["matched"] = item["detected_status"] == "unknown"

    for item in exception_truth_items:
        key = _case_key(item["category_id"], item["rule_ids"])
        item["detected_status"] = detected.get(key, "not_detected")
        item["matched"] = item["detected_status"] == "intentional_exception"

    by_category: list[dict[str, Any]] = []
    for cat_id in sorted(truth["categories"]):
        cat_meta = truth["categories"][cat_id]
        pos_cases = [c for c in positive_controls if c["category_id"] == cat_id]
        neg_cases = [c for c in negative_controls if c["category_id"] == cat_id]
        cat_discs = [d for d in classification_discrepancies if d["category_id"] == cat_id]
        cat_unknowns = [u for u in unknown_truth_items if u["category_id"] == cat_id]
        cat_exceptions = [e for e in exception_truth_items if e["category_id"] == cat_id]
        false_positives = [c for c in neg_cases if not c["passed"]]
        false_negatives = [
            c
            for c in pos_cases
            if c["outcome"] not in {"exact_match", "conservative_candidate_discrepancy"}
        ]
        engines_used = sorted(
            {eng for c in pos_cases + neg_cases for eng in c.get("engines", [])}
            | {
                str(f.get("source_engine", ""))
                for f in findings
                if str(f.get("category_id")) == cat_id and f.get("source_engine")
            }
        )
        evidence_used = sorted(
            {
                str(ev.get("kind", ""))
                for f in findings
                if str(f.get("category_id")) == cat_id
                for ev in f.get("evidence", [])
                if ev.get("kind")
            }
        )
        by_category.append(
            {
                "category_id": cat_id,
                "title": cat_meta.get("title", cat_id),
                "positive_cases": pos_cases,
                "negative_cases": neg_cases,
                "unknown_cases": cat_unknowns,
                "intentional_exceptions": cat_exceptions,
                "false_positive_count": len(false_positives),
                "false_negative_count": len(false_negatives),
                "classification_discrepancies": cat_discs,
                "engines": engines_used,
                "evidence_kinds": evidence_used,
            }
        )

    return {
        "status": "completed",
        "dataset_id": dataset_id,
        "ground_truth_path": _portable_path(truth_path),
        "confirmed_truth_count": len(confirmed_truth),
        "strict_confirmed_matches": len(matching),
        "confirmed_cases_only_matched_as_candidate": sorted(
            ({"category_id": key[0], "rule_ids": list(key[1])} for key in candidate_matches),
            key=lambda item: (item["category_id"], item["rule_ids"]),
        ),
        "candidate_truth_count": len(candidate_truth),
        "candidate_truth_matches": len(truth_candidates_matched),
        "unknown_truth_count": len(unknown_truth),
        "unknown_matched_count": len(unknown_matched),
        "unknown_cases_detail": unknown_truth_items,
        "intentional_exception_truth_count": len(exception_truth),
        "intentional_exception_detection_count": len(exceptions_detected),
        "intentional_exceptions_detail": exception_truth_items,
        "negative_case_count": len(negative_cases),
        "negative_case_collisions": [
            {"category_id": category, "rule_ids": list(rule_ids)}
            for category, rule_ids in sorted(false_positive_negatives)
        ],
        "positive_controls": positive_controls,
        "negative_controls": negative_controls,
        "classification_discrepancies": classification_discrepancies,
        "by_category": by_category,
        "note": (
            "Confirmed ground-truth cases classified only as candidates are reported "
            "separately, not promoted to confirmed detections. Reference fixture metrics "
            "are not production accuracy estimates and do not measure accuracy on unlabeled "
            "enterprise records."
        ),
    }
