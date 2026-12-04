from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from fpi.adapters.batfish import check_backend, parse_snapshot
from fpi.assessment import run_assessment
from fpi.ingestion import load_dataset
from fpi.normalization import normalize_dataset
from fpi.schema import SchemaValidationError, validate_dataset

DATASET_DIR = os.environ.get("FPI_TEST_DATASET_DIR")


@pytest.fixture(scope="module")
def dataset_directory() -> Path:
    if not DATASET_DIR:
        pytest.skip("Set FPI_TEST_DATASET_DIR to an external generated dataset directory.")
    path = Path(DATASET_DIR).resolve()
    if not path.is_dir():
        pytest.skip(f"External dataset directory is not available: {path}")
    return path


def test_ingestion_and_schema_contract_do_not_require_ground_truth(
    dataset_directory: Path,
    tmp_path: Path,
) -> None:
    operational_only = tmp_path / "external"
    shutil.copytree(dataset_directory, operational_only)
    assert not list(operational_only.glob("*expected_findings*"))
    bundle = load_dataset(operational_only)
    validate_dataset(bundle)
    normalized = normalize_dataset(bundle)
    assert normalized.rules["enabled"].dtype == bool
    assert normalized.rules["sequence_number"].dtype.kind in {"i", "u"}
    assert normalized.manifest["assessment_date"].isoformat() == "2026-12-04"
    assert not hasattr(bundle, "ground_truth")


def test_schema_validation_rejects_bad_external_reference(
    dataset_directory: Path,
    tmp_path: Path,
) -> None:
    copied = tmp_path / "invalid"
    shutil.copytree(dataset_directory, copied)
    rules_path = copied / "firewall_rules.csv"
    text = rules_path.read_text(encoding="utf-8").replace("10.10.0.0/16", "10.10.0.1/16", 1)
    rules_path.write_text(text, encoding="utf-8")
    with pytest.raises(SchemaValidationError, match="Invalid strict CIDR"):
        validate_dataset(load_dataset(copied))


def test_actual_mangle_opi_governance_and_isolated_benchmark(
    dataset_directory: Path,
) -> None:
    report = run_assessment(dataset_directory, benchmark=True)
    mangle = report["engines"]["mangle"]
    assert "mangle-go" in mangle["engine"]
    assert mangle["engine_version"] == "0.7.0"
    assert mangle["analysis_status"] == "completed"
    findings = mangle["findings"]

    def has_finding(category: str, status: str, subject: str) -> bool:
        return any(
            item["category_id"] == category
            and item["status"] == status
            and subject in item["subject_ids"]
            for item in findings
        )

    assert has_finding("P01", "confirmed", "REF-R001")
    assert has_finding("P06", "candidate", "REF-R011")
    assert has_finding("P06", "unknown", "REF-R028")
    assert has_finding("P08", "candidate", "REF-R014")
    assert has_finding("P11", "confirmed", "REF-R018")
    assert has_finding("P11", "intentional_exception", "REF-R034")
    assert all(
        item["evidence"] and item["proof"]
        for item in findings
        if item["status"] not in {"intentional_exception"}
    )

    opi = report["engines"]["opi"]
    assert opi["engine"] == "Open Process Intelligence"
    assert opi["status"] == "completed"
    assert opi["case_count"] == 500
    assert opi["event_count"] > 0
    assert opi["directly_follows"]
    assert opi["variants"]
    assert opi["bottlenecks"]

    governance = report["engines"]["custom_governance"]
    assert governance["origin"].startswith("FPI deterministic")
    reasons = {item["reason"] for item in governance["violations"]}
    assert "Change log explicitly records implementation without approval." in reasons
    assert "Rule review date exceeds the configured review interval." in reasons
    assert any(item["rule_id"] == "REF-R019" for item in governance["violations"])
    assert not any(
        item["category_id"] == "P12" and "REF-R035" in item["subject_ids"]
        for item in report["findings"]
    )

    benchmark = report["benchmark"]
    assert benchmark["status"] == "completed"
    assert benchmark["strict_confirmed_matches"] == 3
    assert len(benchmark["confirmed_cases_only_matched_as_candidate"]) == 2
    assert benchmark["intentional_exception_detection_count"] == 2
    assert benchmark["negative_case_collisions"] == []


def test_batfish_reports_unavailable_without_fabricated_parse(
    dataset_directory: Path,
) -> None:
    status = check_backend()
    assert status["status"] in {"available", "unavailable"}
    snapshot = parse_snapshot(
        dataset_directory.parent.parent.parent / "snapshots" / "synthetic" / dataset_directory.name,
        "fpi-test",
        "fpi-test-snapshot",
    )
    if status["status"] == "unavailable":
        assert snapshot["analysis_status"] == "not_run"
    else:
        assert snapshot["analysis_status"] in {"parsed", "parse_issues", "incomplete", "failed"}


def test_full_twelve_category_assessment_when_batfish_available(
    dataset_directory: Path,
) -> None:
    status = check_backend()
    if status["status"] != "available":
        pytest.skip("Local Batfish backend unavailable.")
    snapshot_dir = (
        dataset_directory.parent.parent.parent / "snapshots" / "synthetic" / dataset_directory.name
    )
    report = run_assessment(
        dataset_directory,
        benchmark=True,
        batfish_snapshot=snapshot_dir,
        batfish_network="fpi-pytest-full",
        batfish_snapshot_name="ref-full",
    )
    assert report["batfish"]["status"] == "available"
    assert report["batfish"]["analysis_status"] == "parsed"
    assert report["batfish"]["diagnostics"]["init_issues_count"] == 0
    assert report["batfish"]["diagnostics"]["parse_warnings_count"] == 0
    assert report["engines"]["duckdb_telemetry"]["engine"] == "DuckDB"
    assert all(
        row["execution_state"] == "executed"
        for row in report["summary"]["assessment_coverage"]
    )

    benchmark = report["benchmark"]
    assert benchmark["confirmed_truth_count"] == 9
    assert benchmark["strict_confirmed_matches"] == 7
    assert len(benchmark["confirmed_cases_only_matched_as_candidate"]) == 2
    assert benchmark["candidate_truth_matches"] == 3
    assert benchmark["unknown_matched_count"] == 1
    assert benchmark["intentional_exception_detection_count"] == 2
    assert benchmark["negative_case_collisions"] == []
    assert len(benchmark["by_category"]) == 12
    assert all(row["false_positive_count"] == 0 for row in benchmark["by_category"])
    assert all(row["false_negative_count"] == 0 for row in benchmark["by_category"])
