"""Deterministic CSV serialization for assessment findings."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

CSV_COLUMNS = [
    "finding_id",
    "category_id",
    "category_title",
    "status",
    "severity",
    "confidence",
    "source_engine",
    "subject_ids",
    "firewall_ids",
    "summary",
    "recommended_review",
    "verification_requirements",
    "evidence_count",
    "has_mangle_proof",
    "evidence_summary",
]


def _format_evidence_summary(evidence: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for item in evidence[:5]:
        kind = str(item.get("kind", "evidence"))
        if "fact" in item:
            parts.append(f"{kind}:{item['fact']}")
        elif "record_id" in item:
            case_id = item.get("case_id", "")
            parts.append(f"{kind}:{item['record_id']}({case_id})")
        elif "fields" in item or "last_review_date" in item:
            fields = ",".join(str(f) for f in item.get("fields", []))
            review_date = item.get("last_review_date") or ""
            detail = fields or review_date
            parts.append(f"{kind}:{detail}")
        else:
            parts.append(kind)
    if len(evidence) > 5:
        parts.append(f"...(+{len(evidence) - 5} more)")
    return " | ".join(parts)


def render_findings_csv(findings: list[dict[str, Any]]) -> str:
    """Serialize findings to deterministic UTF-8 CSV."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for finding in sorted(findings, key=lambda item: str(item.get("finding_id", ""))):
        evidence = list(finding.get("evidence", []))
        writer.writerow(
            {
                "finding_id": finding.get("finding_id", ""),
                "category_id": finding.get("category_id", ""),
                "category_title": finding.get("category_title", ""),
                "status": finding.get("status", ""),
                "severity": finding.get("severity", ""),
                "confidence": finding.get("confidence", ""),
                "source_engine": finding.get("source_engine", ""),
                "subject_ids": ";".join(str(s) for s in finding.get("subject_ids", [])),
                "firewall_ids": ";".join(str(f) for f in finding.get("firewall_ids", [])),
                "summary": finding.get("summary", ""),
                "recommended_review": finding.get("recommended_review", ""),
                "verification_requirements": finding.get("verification_requirements", ""),
                "evidence_count": len(evidence),
                "has_mangle_proof": "true" if finding.get("proof") else "false",
                "evidence_summary": _format_evidence_summary(evidence),
            }
        )
    return buffer.getvalue()


def write_findings_csv(findings: list[dict[str, Any]], output_path: Path | str) -> None:
    path = Path(output_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_findings_csv(findings), encoding="utf-8", newline="\n")
