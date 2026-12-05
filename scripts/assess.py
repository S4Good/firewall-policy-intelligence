"""Run assessment engines against an external synthetic or authorized dataset directory."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fpi.assessment import run_assessment  # noqa: E402
from fpi.reporting import (  # noqa: E402
    render_json,
    utc_now_iso,
    write_findings_csv,
    write_html_report,
    write_json,
    write_markdown_report,
    write_rule_summary_csv,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-dir",
        default=os.environ.get("FPI_DATASET_DIR"),
        help="External dataset directory (or set FPI_DATASET_DIR).",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Compare against separate ground truth.",
    )
    parser.add_argument("--batfish-snapshot", type=Path, help="Local Batfish snapshot directory.")
    parser.add_argument("--batfish-network", default="fpi-local")
    parser.add_argument("--batfish-snapshot-name", default="fpi-snapshot")
    parser.add_argument("--review-sla-days", type=int, default=30)
    parser.add_argument("--rule-review-interval-days", type=int, default=180)
    parser.add_argument("--output", type=Path, help="Write JSON report to this path.")
    parser.add_argument("--csv-output", type=Path, help="Write flat findings CSV to this path.")
    parser.add_argument(
        "--rule-summary-output", type=Path, help="Write one row per referenced rule to CSV."
    )
    parser.add_argument("--md-output", type=Path, help="Write Markdown report to this path.")
    parser.add_argument("--html-output", type=Path, help="Write standalone HTML report to path.")
    parser.add_argument(
        "--executive-html-output",
        type=Path,
        help="Optional second path for the standalone executive HTML report.",
    )
    parser.add_argument(
        "--benchmark-output",
        type=Path,
        help="Write benchmark-only JSON output to this path (requires --benchmark).",
    )
    parser.add_argument(
        "--reference-benchmark-json",
        type=Path,
        help="Optional reference benchmark JSON file to embed in Markdown/HTML reports.",
    )
    args = parser.parse_args()
    if not args.dataset_dir:
        parser.error("Provide --dataset-dir or set FPI_DATASET_DIR.")
    if args.benchmark_output and not args.benchmark:
        parser.error("--benchmark-output requires --benchmark.")

    report = run_assessment(
        args.dataset_dir,
        benchmark=args.benchmark,
        batfish_snapshot=args.batfish_snapshot,
        batfish_network=args.batfish_network,
        batfish_snapshot_name=args.batfish_snapshot_name,
        review_sla_days=args.review_sla_days,
        rule_review_interval_days=args.rule_review_interval_days,
    )

    report_generated_at = utc_now_iso()
    if isinstance(report.get("execution_provenance"), dict):
        report["execution_provenance"]["report_generated_at"] = report_generated_at

    reference_benchmark = report.get("benchmark")
    if args.reference_benchmark_json and args.reference_benchmark_json.is_file():
        loaded = json.loads(args.reference_benchmark_json.read_text(encoding="utf-8"))
        reference_benchmark = loaded.get("benchmark", loaded)

    wrote_any = False
    if args.output:
        write_json(report, args.output)
        wrote_any = True
    if args.csv_output:
        write_findings_csv(report["findings"], args.csv_output)
        wrote_any = True
    if args.rule_summary_output:
        write_rule_summary_csv(
            report["summary"]["findings"]["rule_summary"], args.rule_summary_output
        )
        wrote_any = True
    if args.md_output:
        write_markdown_report(
            report,
            args.md_output,
            reference_benchmark=reference_benchmark,
            report_generated_at=report_generated_at,
        )
        wrote_any = True
    if args.html_output:
        write_html_report(
            report,
            args.html_output,
            reference_benchmark=reference_benchmark,
            report_generated_at=report_generated_at,
        )
        wrote_any = True
    if args.executive_html_output:
        write_html_report(
            report,
            args.executive_html_output,
            reference_benchmark=reference_benchmark,
            report_generated_at=report_generated_at,
        )
        wrote_any = True
    if args.benchmark_output and "benchmark" in report:
        benchmark_doc = {
            "schema_version": report["schema_version"],
            "dataset_id": report["dataset_id"],
            "assessment_date": report["assessment_date"],
            "input_directory": report["input_directory"],
            "execution_provenance": report["execution_provenance"],
            "execution_timings_seconds": report["execution_timings_seconds"],
            "timing_interpretation": report["timing_interpretation"],
            "summary": report["summary"],
            "batfish": report["batfish"],
            "benchmark": report["benchmark"],
        }
        write_json(benchmark_doc, args.benchmark_output)
        wrote_any = True
    if not wrote_any:
        print(render_json(report), end="")


if __name__ == "__main__":
    main()
