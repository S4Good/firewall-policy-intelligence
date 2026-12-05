"""Benchmark findings against independent fixture truth (the only GT reader)."""

from __future__ import annotations

import copy
import json
import os
from collections import Counter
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
            "The fixture describes a confirmed zero-hit observation over the covered window, "
            "while the engine returns candidate. Observation certainty and permission to remove "
            "a rule are separate questions: human change review does not itself justify this "
            "status disagreement. Preserve both labels and count the exact-status mismatch; "
            "zero observed hits do not establish that the rule is unnecessary."
        ),
        "ground_truth_modified": "false",
    },
    "P08": {
        "ground_truth_status": "confirmed",
        "engine_status": "candidate",
        "rationale": (
            "The fixture labels the retired-application reference confirmed, while the engine "
            "returns candidate. A retired inventory reference can be observed without proving "
            "that access is obsolete or safe to remove. Historical rule hits require checking "
            "their dates against retirement and validating application mapping; they do not "
            "alone prove post-retirement application activity. Preserve and score the mismatch."
        ),
        "ground_truth_modified": "false",
    },
}

_POSITIVE_STATUSES = frozenset({"confirmed", "candidate"})


def _case_key(category_id: str, rule_ids: list[str]) -> tuple[str, tuple[str, ...]]:
    return category_id, tuple(sorted(set(rule_ids)))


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

    detected_statuses: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    detected_engines: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    detected_evidence_kinds: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    for finding in findings:
        key = _case_key(finding["category_id"], finding["subject_ids"])
        detected_statuses.setdefault(key, set()).add(str(finding["status"]))
        engines = detected_engines.setdefault(key, set())
        if finding.get("source_engine"):
            engines.add(str(finding["source_engine"]))
        kinds = detected_evidence_kinds.setdefault(key, set())
        kinds.update(str(ev["kind"]) for ev in finding.get("evidence", []) if ev.get("kind"))

    def observation(category: str, rule_ids: list[str]) -> dict[str, Any]:
        key = _case_key(category, rule_ids)
        statuses = sorted(detected_statuses.get(key, {"not_detected"}))
        return {
            "category_id": category,
            "rule_ids": list(key[1]),
            "detected_statuses": statuses,
            "detected_status": statuses[0] if len(statuses) == 1 else "conflicting_statuses",
            "engines": sorted(detected_engines.get(key, set())),
            "evidence_kinds": sorted(detected_evidence_kinds.get(key, set())),
        }

    positive_controls = []
    negative_controls = []
    for case in truth["test_cases"]:
        observed = observation(str(case["category"]), case["rule_ids"])
        observed.update(
            {"case_id": case["case_id"], "expected_status": str(case["expected_status"])}
        )
        if case["polarity"] == "positive":
            positive_controls.append(observed)
        elif case["polarity"] == "negative":
            negative_controls.append(observed)
        else:
            raise ValueError(f"Unsupported benchmark control polarity: {case['polarity']}")

    unknown_truth_items = []
    exception_truth_items = []
    by_category = []
    for category, meta in truth["categories"].items():
        for field, destination in (
            ("unknown_cases", unknown_truth_items),
            ("intentional_exceptions", exception_truth_items),
        ):
            for item in meta.get(field, []):
                observed = observation(category, item["rule_ids"])
                observed.update({"case_id": item.get("case_id"), "reason": item.get("reason", "")})
                destination.append(observed)
        keys = [key for key in detected_statuses if key[0] == category]
        by_category.append(
            {
                "category_id": category,
                "title": meta.get("title", category),
                "engines": sorted({engine for key in keys for engine in detected_engines[key]}),
                "evidence_kinds": sorted(
                    {kind for key in keys for kind in detected_evidence_kinds[key]}
                ),
            }
        )

    result = {
        "status": "completed",
        "dataset_id": dataset_id,
        "ground_truth_path": _portable_path(truth_path),
        "positive_controls": positive_controls,
        "negative_controls": negative_controls,
        "unknown_cases_detail": unknown_truth_items,
        "intentional_exceptions_detail": exception_truth_items,
        "by_category": by_category,
    }
    result = refresh_saved_benchmark(result)
    result["metric_basis"] = "exact_entity_join_to_provided_findings"
    annotated_keys = {
        _case_key(case["category_id"], case["rule_ids"])
        for case in positive_controls
        + negative_controls
        + unknown_truth_items
        + exception_truth_items
    }
    result["observed_finding_count"] = len(findings)
    result["unlabelled_finding_count"] = sum(
        _case_key(f["category_id"], f["subject_ids"]) not in annotated_keys for f in findings
    )
    return result


def _statuses(case: dict[str, Any]) -> set[str]:
    raw = case.get("detected_statuses")
    if raw is None:
        raw = [case.get("detected_status", "not_detected")]
    return {str(status) for status in raw} or {"not_detected"}


def _refresh_control(case: dict[str, Any], *, positive: bool) -> dict[str, Any]:
    result = copy.deepcopy(case)
    statuses = _statuses(result)
    result["detected_statuses"] = sorted(statuses)
    result["detected_status"] = (
        next(iter(statuses)) if len(statuses) == 1 else "conflicting_statuses"
    )
    result["rule_ids"] = list(_case_key(result["category_id"], result["rule_ids"])[1])
    result["detection_only_match"] = bool(statuses & _POSITIVE_STATUSES)
    result["strict_status_match"] = statuses == {result["expected_status"]}
    if positive:
        if result["strict_status_match"]:
            result["outcome"] = "exact_match"
        elif statuses == {"candidate"} and result["expected_status"] == "confirmed":
            result["outcome"] = "candidate_status_disagreement"
        elif result["detection_only_match"]:
            result["outcome"] = "status_disagreement"
        else:
            result["outcome"] = "not_detected_as_positive"
    else:
        result["negative_control_collision"] = result["detection_only_match"]
        result["passed"] = not result["negative_control_collision"]
        result["passed_definition"] = (
            "No confirmed/candidate result for this exact control; not proof the category ran."
        )
    return result


def _scores(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    return {
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def _metrics(positive: list[dict[str, Any]], negative: list[dict[str, Any]]) -> dict[str, Any]:
    strict_tp = sum(case["strict_status_match"] for case in positive)
    detection_tp = sum(case["detection_only_match"] for case in positive)
    # A wrong positive status is one wrong predicted label and one missing expected label.
    wrong_status = sum(
        case["detection_only_match"] and not case["strict_status_match"] for case in positive
    )
    collisions = sum(case["negative_control_collision"] for case in negative)
    strict_fp = collisions + wrong_status
    strict_fn = len(positive) - strict_tp
    detection_fn = len(positive) - detection_tp
    common = {
        "expected_positive_count": len(positive),
        "negative_control_count": len(negative),
        "negative_control_collision_count": collisions,
        "scope": "Annotated fixture controls only; not all emitted findings or enterprise rules.",
    }
    return {
        "strict_classification": {
            **common,
            "true_positive_count": strict_tp,
            "false_positive_count": strict_fp,
            "false_negative_count": strict_fn,
            "predicted_status_error_count": wrong_status,
            **_scores(strict_tp, strict_fp, strict_fn),
        },
        "detection_only": {
            **common,
            "true_positive_count": detection_tp,
            "false_positive_count": collisions,
            "false_negative_count": detection_fn,
            **_scores(detection_tp, collisions, detection_fn),
        },
    }


def refresh_saved_benchmark(benchmark: dict[str, Any]) -> dict[str, Any]:
    """Recalculate metrics from saved controls without reading files or running engines.

    Pass the inner ``report['benchmark']`` object. Returns a deep copy. The helper
    does not revalidate the evidence, attribution, execution or truth behind controls.
    """
    if "positive_controls" not in benchmark or "negative_controls" not in benchmark:
        raise ValueError("Saved benchmark must contain positive_controls and negative_controls.")
    result = copy.deepcopy(benchmark)
    positive = [_refresh_control(case, positive=True) for case in result["positive_controls"]]
    negative = [_refresh_control(case, positive=False) for case in result["negative_controls"]]
    for polarity, cases in (("positive", positive), ("negative", negative)):
        keys = [_case_key(case["category_id"], case["rule_ids"]) for case in cases]
        if len(set(keys)) != len(keys):
            raise ValueError(f"Duplicate {polarity} fixture entity/category controls.")
    positive_keys = {_case_key(case["category_id"], case["rule_ids"]) for case in positive}
    negative_keys = {_case_key(case["category_id"], case["rule_ids"]) for case in negative}
    if positive_keys & negative_keys:
        raise ValueError("An exact entity/category control cannot be both positive and negative.")
    if any(case["expected_status"] not in _POSITIVE_STATUSES for case in positive):
        raise ValueError("Positive controls must expect confirmed or candidate status.")

    unknown = copy.deepcopy(result.get("unknown_cases_detail", []))
    exceptions = copy.deepcopy(result.get("intentional_exceptions_detail", []))
    for items, expected in ((unknown, "unknown"), (exceptions, "intentional_exception")):
        for item in items:
            item["matched"] = _statuses(item) == {expected}

    discrepancies = []
    for case in positive:
        if case["detection_only_match"] and not case["strict_status_match"]:
            category = case["category_id"]
            specific = _DISCREPANCY_RATIONALES.get(category, {})
            use_specific = case["expected_status"] == specific.get("ground_truth_status") and case[
                "detected_statuses"
            ] == [specific.get("engine_status")]
            rationale = (
                specific["rationale"]
                if use_specific
                else (
                    "Expected and observed status disagree; no label has been promoted. "
                    "Finding certainty and remediation approval are separate questions."
                )
            )
            discrepancies.append(
                {
                    "case_id": case.get("case_id"),
                    "category_id": category,
                    "rule_ids": case["rule_ids"],
                    "ground_truth_status": case["expected_status"],
                    "engine_status": case["detected_status"],
                    "detected_statuses": case["detected_statuses"],
                    "rationale": rationale,
                    "ground_truth_modified": False,
                    "evidence_requirement_weakened": False,
                }
            )

    metadata = {row["category_id"]: row for row in result.get("by_category", [])}
    categories = sorted(
        set(metadata) | {case["category_id"] for case in positive + negative + unknown + exceptions}
    )
    by_category = []
    for category in categories:
        row = copy.deepcopy(metadata.get(category, {"title": category}))
        pos = [case for case in positive if case["category_id"] == category]
        neg = [case for case in negative if case["category_id"] == category]
        metrics = _metrics(pos, neg)
        strict, detected = metrics["strict_classification"], metrics["detection_only"]
        row.update(
            {
                "category_id": category,
                "positive_cases": pos,
                "negative_cases": neg,
                "unknown_cases": [case for case in unknown if case["category_id"] == category],
                "intentional_exceptions": [
                    case for case in exceptions if case["category_id"] == category
                ],
                "metrics": metrics,
                "strict_match_count": strict["true_positive_count"],
                "strict_false_positive_count": strict["false_positive_count"],
                "strict_false_negative_count": strict["false_negative_count"],
                "detection_match_count": detected["true_positive_count"],
                "detection_false_positive_count": detected["false_positive_count"],
                "detection_false_negative_count": detected["false_negative_count"],
                "negative_control_collision_count": detected["negative_control_collision_count"],
                # Compatibility only; new reports use the explicit metric names above.
                "false_positive_count": detected["false_positive_count"],
                "false_negative_count": detected["false_negative_count"],
                "legacy_count_semantics": "detection_only_on_annotated_controls",
                "classification_discrepancies": [
                    case for case in discrepancies if case["category_id"] == category
                ],
            }
        )
        by_category.append(row)

    confirmed = [case for case in positive if case["expected_status"] == "confirmed"]
    candidates = [case for case in positive if case["expected_status"] == "candidate"]
    confusion = Counter((case["expected_status"], case["detected_status"]) for case in positive)
    metrics = _metrics(positive, negative)
    result.update(
        {
            "metric_schema_version": "2.0",
            "metric_basis": "stored_annotated_control_observations",
            "metric_refresh_runs_engines": False,
            "positive_controls": positive,
            "negative_controls": negative,
            "positive_control_count": len(positive),
            "confirmed_truth_count": len(confirmed),
            "strict_confirmed_matches": sum(case["strict_status_match"] for case in confirmed),
            "confirmed_cases_only_matched_as_candidate": [
                {"category_id": case["category_id"], "rule_ids": case["rule_ids"]}
                for case in confirmed
                if _statuses(case) == {"candidate"}
            ],
            "candidate_truth_count": len(candidates),
            "candidate_truth_matches": sum(case["strict_status_match"] for case in candidates),
            "strict_positive_match_count": metrics["strict_classification"]["true_positive_count"],
            "detection_positive_match_count": metrics["detection_only"]["true_positive_count"],
            "status_disagreement_count": len(discrepancies),
            "classification_discrepancies": discrepancies,
            "confusion_matrix": [
                {"expected_status": expected, "detected_status": actual, "count": count}
                for (expected, actual), count in sorted(confusion.items())
            ],
            "confusion_matrix_scope": (
                "Positive controls only; unknown/exception controls separate."
            ),
            "unknown_truth_count": len(unknown),
            "unknown_matched_count": sum(item["matched"] for item in unknown),
            "unknown_cases_detail": unknown,
            "intentional_exception_truth_count": len(exceptions),
            "intentional_exception_detection_count": sum(item["matched"] for item in exceptions),
            "intentional_exceptions_detail": exceptions,
            "negative_case_count": len(negative),
            "negative_case_collisions": [
                {"category_id": case["category_id"], "rule_ids": case["rule_ids"]}
                for case in negative
                if case["negative_control_collision"]
            ],
            "metrics": metrics,
            "by_category": by_category,
            "metric_definitions": {
                "entity_matching": (
                    "Exact category and complete unordered set of subject rule IDs. "
                    "Subsets, supersets, and related/evidence-only IDs do not match. "
                    "Rule IDs must be unique within the validated dataset."
                ),
                "strict_classification": (
                    "A positive control matches only if its sole observed status equals the "
                    "expected status. A wrong positive status counts as one FP predicted label "
                    "and one FN expected label. Conflicting emitted statuses cannot pass strictly."
                ),
                "detection_only": (
                    "A positive control matches a confirmed or candidate result for its exact "
                    "category/entity set. Unknown, exception, unavailable, and missing results "
                    "do not satisfy positive detection. This score ignores confirmed/candidate "
                    "status disagreement."
                ),
                "negative_control_collision": (
                    "A confirmed/candidate result on the exact category/entity set of an annotated "
                    "negative control. Zero collisions is not zero FP across all emitted findings "
                    "and does not establish that an unavailable detector ran."
                ),
                "scope": (
                    "Precision/recall/F1 describe annotated controls only. Unlabelled findings "
                    "are outside the denominator; no global or enterprise accuracy is estimated."
                ),
                "legacy_fields": (
                    "Per-category false_positive_count/false_negative_count are deprecated "
                    "detection-only aliases. Use strict_* and detection_* fields for reporting."
                ),
            },
            "note": (
                "Report strict classification and detection-only scores together. A status "
                "disagreement remains an exact-classification error even when the issue was "
                "detected. Unknown and exception controls are separate. The 50-rule reference "
                "fixture is partial and small; these metrics are not production accuracy."
            ),
        }
    )
    return result
