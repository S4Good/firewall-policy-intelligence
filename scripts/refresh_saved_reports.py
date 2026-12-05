"""Correct presentation/attribution from archived evidence without running analysis engines.

This command intentionally retains the original assessment date, finding statuses,
flows and execution timings. It is not a new Batfish, Mangle or OPI assessment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fpi.adapters.batfish import refresh_saved_batfish_evidence  # noqa: E402
from fpi.assessment import (  # noqa: E402
    _compute_coverage_and_engines,
    _compute_governance_summary,
    _compute_obsolete_references,
    summarize_execution_timings,
)
from fpi.benchmarking.compare import refresh_saved_benchmark  # noqa: E402
from fpi.findings import summarize_findings  # noqa: E402
from fpi.findings.aggregate import CATEGORY_GUIDANCE  # noqa: E402
from fpi.ingestion import load_dataset  # noqa: E402
from fpi.normalization import normalize_dataset  # noqa: E402
from fpi.reporting import (  # noqa: E402
    build_offline_refresh_provenance,
    utc_now_iso,
    write_findings_csv,
    write_html_report,
    write_json,
    write_markdown_report,
    write_rule_summary_csv,
)
from fpi.schema import validate_dataset  # noqa: E402


def _read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _provenance(
    document: dict[str, Any],
    source: Path,
    revision_date: str,
    dataset: Path,
    snapshot: Path,
    audit: dict[str, Any],
) -> dict[str, Any]:
    previous = document.get("report_revision", {})
    return {
        "revision_date": revision_date,
        "basis": "Archived engine evidence and the matching synthetic dataset/snapshot",
        "new_engine_execution": False,
        "source_assessment_date": str(document["assessment_date"]),
        "source_assessment_sha256": previous.get("source_assessment_sha256") or _sha(source),
        "operational_file_sha256": {
            path.name: _sha(path) for path in sorted(dataset.iterdir()) if path.is_file()
        },
        "snapshot_config_sha256": {
            path.name: _sha(path) for path in sorted((snapshot / "configs").glob("*.cfg"))
        },
        "evidence_corrections": audit,
        "note": (
            "Offline report correction; saved engine statuses/timings describe the original "
            "run, not current backend availability. No new packet-space or process analysis "
            "was performed. Finding statuses and independent fixture truth are unchanged."
        ),
    }


def refresh_reports(
    report_path: Path,
    dataset_directory: Path,
    snapshot_directory: Path,
    benchmark_path: Path,
    output_directory: Path,
    executive_output: Path,
    revision_date: str,
) -> dict[str, Any]:
    date.fromisoformat(revision_date)
    report = _read(report_path)
    benchmark_document = _read(benchmark_path)
    raw = load_dataset(dataset_directory)
    validate_dataset(raw)
    bundle = normalize_dataset(raw)
    if report["dataset_id"] != bundle.manifest["dataset_id"]:
        raise ValueError("Report and dataset IDs differ.")
    if str(report["assessment_date"]) != bundle.manifest["assessment_date"].isoformat():
        raise ValueError("Report and dataset assessment dates differ.")
    if report["summary"]["inventory"]["firewall_rules"] != len(bundle.rules):
        raise ValueError("Rule inventory size differs from the archived assessment.")

    old_finding_statuses = {f["finding_id"]: f["status"] for f in report["findings"]}
    audit = refresh_saved_batfish_evidence(report, bundle.rules, snapshot_directory)
    for finding in report["findings"]:
        finding.update(CATEGORY_GUIDANCE.get((finding["category_id"], finding["status"]), {}))
    if old_finding_statuses != {f["finding_id"]: f["status"] for f in report["findings"]}:
        raise ValueError("Offline report correction must preserve finding IDs and statuses.")
    fsum = summarize_findings(report["findings"], bundle.rules, bundle.firewalls)
    if fsum["aggregation"]["unresolved_subject_ids"]:
        raise ValueError("Archived findings reference rules missing from the supplied inventory.")
    report["summary"]["findings"] = fsum
    report["summary"]["governance"] = _compute_governance_summary(
        bundle, report["engines"]["custom_governance"]
    )
    report["summary"]["obsolete_references"] = _compute_obsolete_references(bundle)
    coverage, engines = _compute_coverage_and_engines(
        report["engines"]["mangle"], report["engines"]["opi"],
        report["engines"]["custom_governance"], report["engines"]["duckdb_telemetry"],
        report["batfish"], fsum,
    )
    report["summary"]["assessment_coverage"] = coverage
    report["summary"]["engine_availability"] = engines
    report["timing_interpretation"] = summarize_execution_timings(
        report["execution_timings_seconds"], is_offline_refresh=True
    )
    report["schema_version"] = "1.3"
    report_generated_at = utc_now_iso()
    prior_executed_at = (
        report.get("execution_provenance", {}).get("executed_at")
        if isinstance(report.get("execution_provenance"), dict)
        else None
    )
    report["report_revision"] = _provenance(
        report, report_path, revision_date, dataset_directory, snapshot_directory, audit
    )
    report["report_revision"]["report_generated_at"] = report_generated_at
    report["execution_provenance"] = build_offline_refresh_provenance(
        dataset_assessment_date=str(report["assessment_date"]),
        executed_at=prior_executed_at,
        report_generated_at=report_generated_at,
        revision_date=revision_date,
        source_assessment_sha256=report["report_revision"]["source_assessment_sha256"],
    )

    reference_directory = dataset_directory.parent / benchmark_document["dataset_id"]
    reference_snapshot = snapshot_directory.parent / benchmark_document["dataset_id"]
    reference_bundle = normalize_dataset(load_dataset(reference_directory))
    ref_audit = refresh_saved_batfish_evidence(
        benchmark_document, reference_bundle.rules, reference_snapshot
    )
    benchmark_document["benchmark"] = refresh_saved_benchmark(benchmark_document["benchmark"])
    prior_bench_executed_at = (
        benchmark_document.get("execution_provenance", {}).get("executed_at")
        if isinstance(benchmark_document.get("execution_provenance"), dict)
        else None
    )
    benchmark_document["report_revision"] = _provenance(
        benchmark_document, benchmark_path, revision_date, reference_directory,
        reference_snapshot, ref_audit,
    )
    benchmark_document["report_revision"]["report_generated_at"] = report_generated_at
    benchmark_document["report_revision"]["note"] += (
        " Benchmark metrics were recalculated from archived annotated control outcomes; "
        "no new detector output was inferred for unannotated cases."
    )
    benchmark_document["execution_provenance"] = build_offline_refresh_provenance(
        dataset_assessment_date=str(benchmark_document["assessment_date"]),
        executed_at=prior_bench_executed_at,
        report_generated_at=report_generated_at,
        revision_date=revision_date,
        source_assessment_sha256=benchmark_document["report_revision"]["source_assessment_sha256"],
    )
    benchmark_document["schema_version"] = "1.3"
    benchmark_document["timing_interpretation"] = summarize_execution_timings(
        benchmark_document["execution_timings_seconds"], is_offline_refresh=True
    )
    benchmark = benchmark_document["benchmark"]

    output_directory.mkdir(parents=True, exist_ok=True)
    write_json(report, output_directory / "assessment.json")
    write_findings_csv(report["findings"], output_directory / "findings.csv")
    write_rule_summary_csv(fsum["rule_summary"], output_directory / "rule_summary.csv")
    write_markdown_report(
        report,
        output_directory / "assessment.md",
        reference_benchmark=benchmark,
        report_generated_at=report_generated_at,
    )
    write_html_report(
        report,
        output_directory / "assessment.html",
        reference_benchmark=benchmark,
        report_generated_at=report_generated_at,
    )
    write_html_report(
        report,
        executive_output,
        reference_benchmark=benchmark,
        report_generated_at=report_generated_at,
    )
    write_json(benchmark_document, benchmark_path)
    return {
        "source_assessment_date": str(report["assessment_date"]),
        "revision_date": revision_date,
        "new_engine_execution": False,
        "records": len(report["findings"]),
        "unique_rule_rows": len(fsum["rule_summary"]),
        "firewall_associations": fsum["aggregation"]["firewall_associations"],
        "p10_mapping": audit,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=Path("reports/enterprise/assessment.json"))
    parser.add_argument("--dataset-dir", type=Path, required=True)
    parser.add_argument("--snapshot-dir", type=Path, required=True)
    parser.add_argument(
        "--benchmark", type=Path, default=Path("reports/reference/benchmark.json")
    )
    parser.add_argument("--output-dir", type=Path, default=Path("reports/enterprise"))
    parser.add_argument(
        "--executive-output", type=Path,
        default=Path("reports/executive/nexora-firewall-assessment.html"),
    )
    parser.add_argument(
        "--revision-date", required=True, help="Report correction date (YYYY-MM-DD)."
    )
    args = parser.parse_args()
    result = refresh_reports(
        args.report, args.dataset_dir, args.snapshot_dir, args.benchmark,
        args.output_dir, args.executive_output, args.revision_date,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
