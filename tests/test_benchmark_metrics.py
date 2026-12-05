"""Regression tests for benchmark denominators, classification and exact entity joins."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from fpi.benchmarking.compare import compare_with_ground_truth, refresh_saved_benchmark


def _control(
    category: str = "P01",
    rules: tuple[str, ...] = ("R1",),
    expected: str = "confirmed",
    observed: str = "confirmed",
) -> dict:
    return {
        "case_id": f"{category}-{'-'.join(rules)}",
        "category_id": category,
        "rule_ids": list(rules),
        "expected_status": expected,
        "detected_status": observed,
    }


def _saved(positive: list[dict], negative: list[dict] | None = None) -> dict:
    return {"positive_controls": positive, "negative_controls": negative or []}


def _truth_dataset(tmp_path: Path, controls: list[dict]) -> Path:
    dataset = tmp_path / "data" / "synthetic" / "reference"
    dataset.mkdir(parents=True)
    truth_dir = tmp_path / "data" / "ground_truth"
    truth_dir.mkdir()
    categories = {
        item["category_id"]: {
            "title": item["category_id"],
            "confirmed_findings": [],
            "candidates": [],
            "intentional_exceptions": [],
        }
        for item in controls
    }
    cases = []
    for item in controls:
        positive = item["expected_status"] in {"confirmed", "candidate"}
        cases.append(
            {
                "case_id": item["case_id"],
                "category": item["category_id"],
                "rule_ids": item["rule_ids"],
                "expected_status": item["expected_status"],
                "polarity": "positive" if positive else "negative",
            }
        )
        if positive:
            field = "confirmed_findings" if item["expected_status"] == "confirmed" else "candidates"
            categories[item["category_id"]][field].append({"rule_ids": item["rule_ids"]})
    (truth_dir / "reference_expected_findings.json").write_text(
        json.dumps({"categories": categories, "test_cases": cases}), encoding="utf-8"
    )
    return dataset


def _finding(rules: list[str], status: str = "confirmed", category: str = "P01") -> dict:
    return {"subject_ids": rules, "category_id": category, "status": status, "evidence": []}


def test_archived_controls_reconcile_strict_and_detection_scores_without_mutation():
    path = Path(__file__).parents[1] / "reports" / "reference" / "benchmark.json"
    original = json.loads(path.read_text(encoding="utf-8"))["benchmark"]
    untouched = copy.deepcopy(original)
    result = refresh_saved_benchmark(original)

    assert original == untouched
    assert refresh_saved_benchmark(result) == result
    assert result["metric_refresh_runs_engines"] is False
    assert result["positive_control_count"] == 12
    assert result["strict_confirmed_matches"] == 7
    assert result["confirmed_truth_count"] == 9
    assert result["candidate_truth_matches"] == result["candidate_truth_count"] == 3
    assert result["strict_positive_match_count"] == 10
    assert result["detection_positive_match_count"] == 12
    assert result["status_disagreement_count"] == 2
    assert result["unknown_matched_count"] == result["unknown_truth_count"] == 1
    assert result["intentional_exception_detection_count"] == 2
    assert result["negative_case_collisions"] == []
    assert result["negative_case_count"] == 12

    strict = result["metrics"]["strict_classification"]
    detection = result["metrics"]["detection_only"]
    assert (
        strict["true_positive_count"],
        strict["false_positive_count"],
        strict["false_negative_count"],
    ) == (10, 2, 2)
    assert strict["precision"] == pytest.approx(10 / 12)
    assert strict["recall"] == pytest.approx(10 / 12)
    assert detection["false_positive_count"] == detection["false_negative_count"] == 0
    for row in result["by_category"]:
        mismatch = row["category_id"] in {"P06", "P08"}
        assert row["strict_false_negative_count"] == int(mismatch)
        assert row["strict_false_positive_count"] == int(mismatch)
        assert row["detection_false_negative_count"] == 0
    assert {row["category_id"] for row in result["classification_discrepancies"]} == {"P06", "P08"}
    assert sum(row["count"] for row in result["confusion_matrix"]) == 12


def test_candidate_truth_is_not_promoted_when_detector_returns_confirmed():
    result = refresh_saved_benchmark(_saved([_control(expected="candidate", observed="confirmed")]))
    assert result["candidate_truth_matches"] == 0
    assert result["strict_positive_match_count"] == 0
    assert result["detection_positive_match_count"] == 1
    assert result["status_disagreement_count"] == 1
    assert result["positive_controls"][0]["detected_status"] == "confirmed"
    assert result["metrics"]["strict_classification"]["false_positive_count"] == 1
    assert result["metrics"]["strict_classification"]["false_negative_count"] == 1


@pytest.mark.parametrize(
    "status", ["unknown", "intentional_exception", "not_detected", "unavailable"]
)
def test_missing_or_nonpositive_observations_do_not_match_positive_truth(status):
    result = refresh_saved_benchmark(_saved([_control(observed=status)]))
    assert result["strict_positive_match_count"] == result["detection_positive_match_count"] == 0
    for metric in result["metrics"].values():
        assert metric["false_negative_count"] == 1
        assert metric["false_positive_count"] == 0
        assert metric["precision"] is None
        assert metric["recall"] == 0


def test_negative_collision_is_scoped_and_unknown_is_not_certified_clear():
    negative = [
        _control(rules=(f"N{i}",), expected="no_finding", observed=status)
        for i, status in enumerate(["confirmed", "candidate", "unknown", "intentional_exception"])
    ]
    result = refresh_saved_benchmark(_saved([_control()], negative))
    assert len(result["negative_case_collisions"]) == 2
    assert result["metrics"]["detection_only"]["false_positive_count"] == 2
    unknown = result["negative_controls"][2]
    assert unknown["detected_status"] == "unknown"
    assert unknown["passed"] is True
    assert "not proof" in unknown["passed_definition"]


@pytest.mark.parametrize(
    ("subjects", "expected_matches"),
    [(["R2", "R1"], 1), (["R1"], 0), (["R1", "R2", "R3"], 0)],
)
def test_pair_matching_uses_complete_unordered_subject_set(tmp_path, subjects, expected_matches):
    dataset = _truth_dataset(tmp_path, [_control(rules=("R1", "R2"))])
    result = compare_with_ground_truth(dataset, [_finding(subjects)])
    assert result["strict_positive_match_count"] == expected_matches
    assert result["unlabelled_finding_count"] == 1 - expected_matches


def test_related_evidence_ids_and_other_categories_do_not_match(tmp_path):
    dataset = _truth_dataset(tmp_path, [_control(rules=("R1", "R2"))])
    evidence_only = _finding(["OTHER"])
    evidence_only["evidence"] = [{"kind": "linkage", "rule_ids": ["R1", "R2"]}]
    wrong_category = _finding(["R1", "R2"], category="P02")
    result = compare_with_ground_truth(dataset, [evidence_only, wrong_category])
    assert result["detection_positive_match_count"] == 0
    assert result["unlabelled_finding_count"] == 2
    assert result["metrics"]["detection_only"]["false_positive_count"] == 0


def test_negative_pair_does_not_label_every_singleton_as_false_positive(tmp_path):
    dataset = _truth_dataset(tmp_path, [_control(rules=("N1", "N2"), expected="no_finding")])
    single = compare_with_ground_truth(dataset, [_finding(["N1"])])
    assert single["negative_case_collisions"] == []
    assert single["unlabelled_finding_count"] == 1
    pair = compare_with_ground_truth(dataset, [_finding(["N2", "N1"])])
    assert len(pair["negative_case_collisions"]) == 1
    assert pair["unlabelled_finding_count"] == 0


def test_repeated_finding_on_one_key_does_not_inflate_true_positives(tmp_path):
    dataset = _truth_dataset(tmp_path, [_control()])
    result = compare_with_ground_truth(dataset, [_finding(["R1"]), _finding(["R1"])])
    assert result["observed_finding_count"] == 2
    assert result["strict_positive_match_count"] == 1
    assert result["status_disagreement_count"] == 0


def test_contradictory_statuses_are_visible_instead_of_selecting_strongest(tmp_path):
    dataset = _truth_dataset(tmp_path, [_control()])
    result = compare_with_ground_truth(
        dataset, [_finding(["R1"], "confirmed"), _finding(["R1"], "candidate")]
    )
    assert result["strict_positive_match_count"] == 0
    assert result["detection_positive_match_count"] == 1
    assert result["positive_controls"][0]["detected_status"] == "conflicting_statuses"
    assert result["positive_controls"][0]["detected_statuses"] == ["candidate", "confirmed"]


def test_unknown_and_exception_controls_are_separate_from_positive_denominator():
    saved = _saved([_control()])
    saved["unknown_cases_detail"] = [_control(rules=("U",), observed="unknown")]
    saved["intentional_exceptions_detail"] = [
        _control(rules=("E1",), observed="intentional_exception"),
        _control(rules=("E2",), observed="candidate"),
    ]
    result = refresh_saved_benchmark(saved)
    assert result["positive_control_count"] == 1
    assert result["unknown_matched_count"] == 1
    assert result["intentional_exception_truth_count"] == 2
    assert result["intentional_exception_detection_count"] == 1


def test_refresh_rejects_unscorable_or_duplicate_controls():
    with pytest.raises(ValueError, match="positive_controls"):
        refresh_saved_benchmark({"strict_confirmed_matches": 7})
    with pytest.raises(ValueError, match="Duplicate positive"):
        refresh_saved_benchmark(
            _saved([_control(rules=("R1", "R2")), _control(rules=("R2", "R1"))])
        )
    with pytest.raises(ValueError, match="both positive and negative"):
        refresh_saved_benchmark(_saved([_control()], [_control(expected="no_finding")]))
