"""Python-to-Go boundary for genuine Mangle policy evaluation."""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import pandas as pd

from fpi.ingestion.dataset import DatasetBundle

MANGLE_PROJECT = Path(__file__).resolve().parents[3] / "reasoning" / "mangle"


def _nullable_string(value: Any) -> str:
    return "" if pd.isna(value) else str(value)


def _date_string(value: Any) -> str:
    return "" if pd.isna(value) else value.isoformat()


def build_fact_payload(bundle: DatasetBundle) -> dict[str, Any]:
    """Translate normalized operational evidence to a JSON transport contract."""
    app_status = dict(
        zip(
            bundle.applications["application_id"].astype(str),
            bundle.applications["status"].astype(str),
            strict=True,
        )
    )
    policy_map = {
        str(item["policy_id"]): item
        for item in bundle.policies.get("policies", [])
        if item.get("status") == "approved" and item.get("policy_type") == "approved_exception"
    }
    usage_groups = {key: group for key, group in bundle.usage.groupby("rule_id", sort=False)}
    events_by_rule = {key: group for key, group in bundle.events.groupby("rule_id", sort=False)}
    assessment_date = bundle.manifest["assessment_date"]
    expected_days = int(bundle.manifest["observation_days"])

    rules: list[dict[str, Any]] = []
    approvals: list[dict[str, str]] = []
    exceptions: list[dict[str, str]] = []
    for row in bundle.rules.to_dict("records"):
        rule_id = str(row["rule_id"])
        usage = usage_groups.get(rule_id, pd.DataFrame(columns=["hits", "telemetry_status"]))
        complete_rows = usage[usage["telemetry_status"].astype(str).eq("complete")]
        observed_days = int(len(complete_rows))
        total_hits = int(complete_rows["hits"].fillna(0).sum()) if observed_days else 0
        app_id = str(row["application_id"])
        policy_id = str(row["security_policy_id"])
        policy = policy_map.get(policy_id)
        rule_events = events_by_rule.get(rule_id)
        rules.append(
            {
                "rule_id": rule_id,
                "firewall_id": str(row["firewall_id"]),
                "acl_id": str(row["acl_id"]),
                "direction": str(row["direction"]),
                "sequence_number": str(row["sequence_number"]),
                "source_cidr": str(row["source_cidr"]),
                "destination_cidr": str(row["destination_cidr"]),
                "protocol": str(row["protocol"]),
                "destination_port_start": _nullable_string(row["destination_port_start"]),
                "destination_port_end": _nullable_string(row["destination_port_end"]),
                "action": str(row["action"]),
                "enabled": str(bool(row["enabled"])).lower(),
                "business_justification": str(row["business_justification"]),
                "application_id": app_id,
                "application_status": app_status[app_id],
                "owner": str(row["owner"]),
                "created_date": _date_string(row["created_date"]),
                "last_review_date": _date_string(row["last_review_date"]),
                "temporary": str(bool(row["temporary"])).lower(),
                "expiration_date": _date_string(row["expiration_date"]),
                "expiration_day": (
                    int(row["expiration_date"].toordinal())
                    if not pd.isna(row["expiration_date"])
                    else 0
                ),
                "assessment_day": int(assessment_date.toordinal()),
                "observed_days": observed_days,
                "expected_days": expected_days,
                "total_hits": total_hits,
                "policy_id": policy_id,
                "approved_exception": (
                    {
                        "policy_id": policy_id,
                        "reason": str(policy["description"]),
                    }
                    if policy is not None
                    else None
                ),
            }
        )
        if rule_events is not None:
            for event in rule_events.to_dict("records"):
                activity = str(event["activity"])
                if activity in {"approved", "change_implemented_without_approval"}:
                    approvals.append(
                        {
                            "case_id": str(event["case_id"]),
                            "rule_id": rule_id,
                            "activity": activity,
                            "timestamp": pd.Timestamp(event["timestamp"]).isoformat(),
                        }
                    )
        if policy is not None:
            exceptions.append(
                {
                    "rule_id": rule_id,
                    "policy_id": policy_id,
                    "reason": str(policy["description"]),
                }
            )

    return {
        "assessment_date": assessment_date.isoformat(),
        "rules": rules,
        "zones": bundle.zones.to_dict("records"),
        "assets": bundle.assets.to_dict("records"),
        "applications": bundle.applications.to_dict("records"),
        "business_requirements": bundle.policies.get("policies", []),
        "approvals": approvals,
        "exceptions": exceptions,
    }


def evaluate_mangle(bundle: DatasetBundle, go_executable: str = "go") -> dict[str, Any]:
    """Run the pinned Mangle Go component; subprocess failures are explicit errors."""
    started = time.perf_counter()
    payload = build_fact_payload(bundle)
    with tempfile.TemporaryDirectory(prefix="fpi-mangle-") as temp_dir:
        input_path = Path(temp_dir) / "facts.json"
        input_path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        command = [
            go_executable,
            "run",
            "./cmd/fpi-mangle",
            "-input-json",
            str(input_path),
        ]
        try:
            completed = subprocess.run(
                command,
                cwd=MANGLE_PROJECT,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"Unable to execute Mangle component: {error}") from error
        if completed.returncode != 0:
            raise RuntimeError(
                "Mangle evaluation failed "
                f"(exit {completed.returncode}): {completed.stderr.strip()}"
            )
        try:
            result = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError("Mangle component returned invalid JSON") from error
    elapsed = round(time.perf_counter() - started, 6)
    result["execution_time_seconds"] = elapsed
    result["transport"] = {
        "component": "go-mangle",
        "command": command[:3],
        "dataset_id": bundle.manifest.get("dataset_id"),
    }
    return result
