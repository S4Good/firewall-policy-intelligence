"""Combine independent engine outputs without changing their evidence or status."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pandas as pd

PROBLEM_CATALOGUE: dict[str, str] = {
    "P01": "Duplicate rules",
    "P02": "Redundant rules",
    "P03": "Fully shadowed rules",
    "P04": "Partially shadowed rules",
    "P05": "Conflicting rules",
    "P06": "Unused rules",
    "P07": "Overly permissive rules",
    "P08": "Obsolete rules",
    "P09": "Segmentation violations",
    "P10": "Cross-firewall inconsistencies",
    "P11": "Expired temporary rules",
    "P12": "Governance failures",
}

CATEGORY_GUIDANCE: dict[tuple[str, str], dict[str, str]] = {
    ("P01", "confirmed"): {
        "recommended_review": (
            "Review both matching rules with the ACL owner to confirm whether the later "
            "duplicate entry can be consolidated under change control."
        ),
        "verification_requirements": (
            "Verify live ACL ordering, logging/hit-counter expectations, and any dependent "
            "automation or policy references before modifying configurations."
        ),
    },
    ("P02", "candidate"): {
        "recommended_review": (
            "Review the Batfish differential equivalence proof with the ACL owner before "
            "scheduling removal of the redundant rule."
        ),
        "verification_requirements": (
            "Confirm that hit-counter tracking, compliance logging, and upstream automation do "
            "not depend on the narrower rule entry before deleting it."
        ),
    },
    ("P03", "confirmed"): {
        "recommended_review": (
            "Inspect the blocking preceding rule(s) with the firewall engineer to determine "
            "whether the shadowed rule should be reordered or retired."
        ),
        "verification_requirements": (
            "Verify intended packet ordering against business requirements and validate any "
            "reordering via Batfish differential reachability prior to deployment."
        ),
    },
    ("P04", "candidate"): {
        "recommended_review": (
            "Review both the intercepted packet subset and remaining reachable subset with "
            "the service owner to confirm whether the preceding opposing rule is intentional."
        ),
        "verification_requirements": (
            "Confirm whether the intercepted traffic represents an intended denial/exception "
            "or an accidental narrowing of the later rule's intended scope."
        ),
    },
    ("P05", "confirmed"): {
        "recommended_review": (
            "Escalate overlapping permit/deny rules to Security Architecture to resolve policy "
            "intent and document any intentional override as an approved exception."
        ),
        "verification_requirements": (
            "Confirm expected enforcement behavior on the overlapping witness flow and validate "
            "rule precedence after any adjustment."
        ),
    },
    ("P06", "candidate"): {
        "recommended_review": (
            "Review with the application owner to determine whether zero observed hits "
            "reflect an inactive rule, a disaster-recovery/seasonal flow, or earlier shadowing."
        ),
        "verification_requirements": (
            "Do not remove based solely on zero hits. Verify failover/annual schedules, "
            "telemetry collection integrity, and packet-space reachability."
        ),
    },
    ("P06", "unknown"): {
        "recommended_review": (
            "Investigate telemetry collection gaps for this rule before assessing usage."
        ),
        "verification_requirements": (
            "Restore complete hit-counter telemetry across the full observation window; "
            "missing telemetry is never evidence of zero traffic."
        ),
    },
    ("P07", "candidate"): {
        "recommended_review": (
            "Review the broad permitted scope with the application owner and Security "
            "Architecture to narrow source/destination CIDRs and service ports or document a "
            "formal approved exception."
        ),
        "verification_requirements": (
            "Analyze observed traffic flows to identify exact required endpoints and ports "
            "before tightening the rule under change control."
        ),
    },
    ("P07", "intentional_exception"): {
        "recommended_review": (
            "Confirm during periodic security review that the approved exception remains "
            "necessary and appropriately scoped."
        ),
        "verification_requirements": (
            "Verify exception policy validity, compensating controls, and modeled network "
            "reachability."
        ),
    },
    ("P08", "candidate"): {
        "recommended_review": (
            "Confirm with the application and asset owners whether traffic matching this "
            "rule has migrated or if lingering dependencies still rely on the retired service."
        ),
        "verification_requirements": (
            "Cross-check active hit counters, CMDB application/asset decommissioning status, "
            "and downstream host dependencies before deprecating the rule."
        ),
    },
    ("P09", "confirmed"): {
        "recommended_review": (
            "Immediately review the unauthorized cross-zone path with Network Security and "
            "the application owner to block or isolate the segmentation violation."
        ),
        "verification_requirements": (
            "Verify active sessions on the witness flow, confirm no emergency waiver exists, "
            "and validate isolation via Batfish reachability after change implementation."
        ),
    },
    ("P10", "confirmed"): {
        "recommended_review": (
            "Reconcile the disagreeing firewall rules linked to the shared security policy "
            "with the policy owner and firewall operations."
        ),
        "verification_requirements": (
            "Confirm the authoritative policy action (permit vs. deny) and re-run Batfish "
            "cross-firewall testFilters verification across all affected enforcement points."
        ),
    },
    ("P11", "confirmed"): {
        "recommended_review": (
            "Escalate to the rule owner to either renew the temporary exception with formal "
            "approval or schedule controlled decommissioning."
        ),
        "verification_requirements": (
            "Confirm active traffic dependence and obtain formal change approval prior to "
            "extending expiration or removing the rule."
        ),
    },
    ("P11", "intentional_exception"): {
        "recommended_review": (
            "Track expiration date and initiate renewal or retirement prior to expiry."
        ),
        "verification_requirements": (
            "Confirm the recorded approval covers the current expiration window and scope."
        ),
    },
    ("P12", "confirmed"): {
        "recommended_review": (
            "Remediate the documented governance gap through the change-management workflow "
            "(complete attestation review, record owner/justification, or audit unapproved change)."
        ),
        "verification_requirements": (
            "Verify change-ticket records, management approvals, and attestation timestamps "
            "against current organizational policy thresholds."
        ),
    },
}

_DEFAULT_GUIDANCE = {
    "recommended_review": "Conduct qualified security engineer review prior to any change.",
    "verification_requirements": (
        "Validate operational evidence, business ownership, and network semantics manually."
    ),
}


def _guidance_for(category_id: str, status: str) -> dict[str, str]:
    return CATEGORY_GUIDANCE.get((category_id, status), _DEFAULT_GUIDANCE)


def _rule_firewall_map(rules: pd.DataFrame | None) -> dict[str, str]:
    if rules is None or rules.empty:
        return {}
    return dict(
        zip(
            rules["rule_id"].astype(str),
            rules["firewall_id"].astype(str),
            strict=True,
        )
    )


def aggregate_findings(
    mangle: dict[str, Any],
    process: dict[str, Any],
    rules: pd.DataFrame | None = None,
    batfish: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Combine independent engine outputs without altering status, evidence, or proof."""
    fw_map = _rule_firewall_map(rules)
    findings: list[dict[str, Any]] = []

    raw_engine_findings = list(mangle.get("findings", []))
    if batfish:
        raw_engine_findings.extend(batfish.get("findings", []))

    for item in raw_engine_findings:
        finding = dict(item)
        category_id = str(finding["category_id"])
        status = str(finding["status"])
        subject_ids = [str(subject) for subject in finding.get("subject_ids", [])]
        guidance = _guidance_for(category_id, status)
        finding["category_title"] = PROBLEM_CATALOGUE.get(category_id, category_id)
        if fw_map:
            finding["firewall_ids"] = sorted({fw_map[rid] for rid in subject_ids if rid in fw_map})
        else:
            finding.setdefault("firewall_ids", [])
        finding["recommended_review"] = guidance["recommended_review"]
        finding["verification_requirements"] = guidance["verification_requirements"]
        findings.append(finding)

    for violation in process["custom_governance_checks"]["violations"]:
        rule_id = str(violation["rule_id"])
        status = str(violation["status"])
        guidance = _guidance_for("P12", status)
        firewall_ids = [fw_map[rule_id]] if rule_id in fw_map else []
        findings.append(
            {
                "finding_id": violation["finding_id"],
                "category_id": "P12",
                "category_title": PROBLEM_CATALOGUE["P12"],
                "status": status,
                "severity": "high",
                "confidence": 1.0,
                "subject_ids": [rule_id],
                "firewall_ids": firewall_ids,
                "summary": violation["reason"],
                "evidence": (
                    [
                        {
                            "kind": "change_event",
                            "record_id": violation["evidence_event_id"],
                            "case_id": violation["case_id"],
                            **(
                                {"elapsed_days": round(float(violation["elapsed_days"]), 2)}
                                if "elapsed_days" in violation
                                else {}
                            ),
                        }
                    ]
                    if violation.get("evidence_event_id")
                    else [
                        {
                            "kind": "rule_metadata",
                            "fields": violation.get("evidence_fields", []),
                            "last_review_date": violation.get("last_review_date"),
                        }
                    ]
                ),
                "source_engine": "fpi-custom-governance-check",
                "recommended_review": guidance["recommended_review"],
                "verification_requirements": guidance["verification_requirements"],
            }
        )
    return sorted(findings, key=lambda finding: finding["finding_id"])


def summarize_findings(
    findings: list[dict[str, Any]],
    rules: pd.DataFrame,
    firewalls: pd.DataFrame,
) -> dict[str, Any]:
    """Compute structured finding counts by status, category, engine, firewall, and unique rules."""
    fw_map = _rule_firewall_map(rules)
    status_order = ["confirmed", "candidate", "unknown", "intentional_exception"]
    by_status = {status: 0 for status in status_order}
    by_category: dict[str, dict[str, Any]] = {
        cat_id: {
            "category_id": cat_id,
            "title": title,
            "total": 0,
            "confirmed": 0,
            "candidate": 0,
            "unknown": 0,
            "intentional_exception": 0,
        }
        for cat_id, title in PROBLEM_CATALOGUE.items()
    }
    by_engine: Counter[str] = Counter()
    unique_all: set[str] = set()
    unique_actionable: set[str] = set()
    unique_by_status: dict[str, set[str]] = {status: set() for status in status_order}

    fw_rule_counts = rules.groupby("firewall_id").size().to_dict() if not rules.empty else {}
    fw_meta = {
        str(row["firewall_id"]): {
            "firewall_id": str(row["firewall_id"]),
            "name": str(row.get("name", row["firewall_id"])),
            "location": str(row.get("location", "")),
            "total_rules": int(fw_rule_counts.get(str(row["firewall_id"]), 0)),
            "affected_rule_ids": set(),
            "total_findings": 0,
            "confirmed": 0,
            "candidate": 0,
            "unknown": 0,
            "intentional_exception": 0,
            "by_category": Counter(),
        }
        for row in firewalls.to_dict("records")
    }

    cat_status_counts: Counter[tuple[str, str]] = Counter()

    for finding in findings:
        cat_id = str(finding["category_id"])
        status = str(finding["status"])
        engine = str(finding["source_engine"])
        subjects = [str(s) for s in finding.get("subject_ids", [])]

        by_status[status] = by_status.get(status, 0) + 1
        by_engine[engine] += 1
        cat_status_counts[(cat_id, status)] += 1

        if cat_id not in by_category:
            by_category[cat_id] = {
                "category_id": cat_id,
                "title": PROBLEM_CATALOGUE.get(cat_id, cat_id),
                "total": 0,
                "confirmed": 0,
                "candidate": 0,
                "unknown": 0,
                "intentional_exception": 0,
            }
        by_category[cat_id]["total"] += 1
        by_category[cat_id][status] = by_category[cat_id].get(status, 0) + 1

        unique_all.update(subjects)
        unique_by_status.setdefault(status, set()).update(subjects)
        if status in {"confirmed", "candidate"}:
            unique_actionable.update(subjects)

        finding_fws = {fw_map[rid] for rid in subjects if rid in fw_map}
        for fw_id in finding_fws:
            if fw_id not in fw_meta:
                continue
            bucket = fw_meta[fw_id]
            bucket["total_findings"] += 1
            bucket[status] = bucket.get(status, 0) + 1
            bucket["by_category"][cat_id] += 1
            bucket["affected_rule_ids"].update(rid for rid in subjects if fw_map.get(rid) == fw_id)

    by_firewall_list: list[dict[str, Any]] = []
    for fw_id in sorted(fw_meta):
        bucket = fw_meta[fw_id]
        by_firewall_list.append(
            {
                "firewall_id": bucket["firewall_id"],
                "name": bucket["name"],
                "location": bucket["location"],
                "total_rules": bucket["total_rules"],
                "unique_affected_rules": len(bucket["affected_rule_ids"]),
                "total_findings": bucket["total_findings"],
                "confirmed": bucket["confirmed"],
                "candidate": bucket["candidate"],
                "unknown": bucket["unknown"],
                "intentional_exception": bucket["intentional_exception"],
                "by_category": dict(sorted(bucket["by_category"].items())),
            }
        )

    by_category_and_status = [
        {
            "category_id": cat_id,
            "category_title": PROBLEM_CATALOGUE.get(cat_id, cat_id),
            "status": status,
            "count": count,
        }
        for (cat_id, status), count in sorted(cat_status_counts.items())
    ]

    return {
        "total_findings": len(findings),
        "by_status": by_status,
        "by_category": by_category,
        "by_category_and_status": by_category_and_status,
        "by_engine": dict(sorted(by_engine.items())),
        "by_firewall": by_firewall_list,
        "unique_affected_rules": len(unique_all),
        "unique_rules_by_status": {
            status: len(rule_ids) for status, rule_ids in unique_by_status.items()
        },
        "unique_rules_confirmed_or_candidate": len(unique_actionable),
    }
