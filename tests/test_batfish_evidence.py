"""Rule provenance corrections require a scoped match, never a backend connection."""

from __future__ import annotations

import copy
from pathlib import Path

import pandas as pd
import pytest

from fpi.adapters.batfish import refresh_saved_batfish_evidence


def _rule(rule_id: str, firewall: str, sequence: int, source: str) -> dict:
    return {
        "rule_id": rule_id, "firewall_id": firewall, "acl_id": "POLICY-IN",
        "sequence_number": sequence, "enabled": True, "temporary": False,
        "source_cidr": source, "destination_cidr": "10.20.0.0/16",
        "protocol": "tcp", "destination_port_start": 443, "destination_port_end": 443,
        "action": "permit",
    }


def _fixture(tmp_path: Path) -> tuple[dict, pd.DataFrame, Path]:
    configs = tmp_path / "snapshot" / "configs"
    configs.mkdir(parents=True)
    first = "10 permit tcp 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443"
    second = "10 permit tcp 10.11.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443"
    later = "160 permit tcp 10.10.50.0 0.0.0.255 10.20.0.0 0.0.255.255 eq 443"
    (configs / "arbitrary-file-a.cfg").write_text(
        f"hostname FW-01\n!\nip access-list extended POLICY-IN\n {first}\n {later}\n!\n"
        "ip access-list extended OTHER\n 10 deny ip any any\n!\n", encoding="utf-8",
    )
    (configs / "arbitrary-file-b.cfg").write_text(
        f"hostname FW-02\n!\nip access-list extended POLICY-IN\n {second}\n!\n",
        encoding="utf-8",
    )
    finding = {
        "finding_id": "FIND-P10-INTENDED-B", "category_id": "P10",
        "subject_ids": ["INTENDED", "B"], "status": "confirmed",
        "summary": "The scopes disagree for the same test flow.",
        "evidence": [{
            "kind": "batfish_cross_firewall_test_filters",
            "firewall_a": {
                "rule_id": "INTENDED", "node": "fw-01", "filter": "POLICY-IN",
                "matched_line": first, "action": "PERMIT", "flow": "saved flow A",
            },
            "firewall_b": {
                "rule_id": "B", "node": "fw-02", "filter": "POLICY-IN",
                "matched_line": second, "action": "PERMIT", "flow": "saved flow B",
            },
        }],
    }
    report = {
        "batfish": {"snapshot": "saved-snapshot", "findings": [copy.deepcopy(finding)]},
        "findings": [finding],
    }
    rules = pd.DataFrame([
        _rule("ACTUAL", "FW-01", 10, "10.10.0.0/16"),
        _rule("INTENDED", "FW-01", 160, "10.10.50.0/24"),
        _rule("B", "FW-02", 10, "10.11.0.0/16"),
    ])
    return report, rules, configs.parent


def test_policy_rule_and_effective_rule_are_distinct_with_scoped_provenance(tmp_path: Path):
    report, rules, snapshot = _fixture(tmp_path)
    audit = refresh_saved_batfish_evidence(report, rules, snapshot)
    assert audit["new_batfish_queries"] == 0
    assert len(audit["corrected_p10_findings"]) == 1
    for finding in [report["findings"][0], report["batfish"]["findings"][0]]:
        assert finding["subject_ids"] == ["INTENDED", "B"]
        assert finding["effective_rule_ids"] == ["ACTUAL", "B"]
        evidence = finding["evidence"][0]
        assert evidence["firewall_a"]["policy_rule_id"] == "INTENDED"
        assert evidence["firewall_a"]["matched_rule_id"] == "ACTUAL"
        assert evidence["firewall_b"]["matched_rule_id"] == "B"
        assert "rule_id" not in evidence["firewall_a"]
        assert evidence["firewall_a"]["mapping_scope"] == {
            "snapshot": "saved-snapshot", "node": "fw-01", "filter": "POLICY-IN",
        }
        assert evidence["firewall_a"]["matched_sequence_number"] == 10
    first_result = copy.deepcopy(report)
    refresh_saved_batfish_evidence(report, rules, snapshot)
    assert report == first_result


def test_saved_line_mismatch_is_not_assigned_to_policy_rule(tmp_path: Path):
    report, rules, snapshot = _fixture(tmp_path)
    side = report["findings"][0]["evidence"][0]["firewall_a"]
    side["matched_line"] = side["matched_line"].replace("permit", "deny")
    refresh_saved_batfish_evidence(report, rules, snapshot)
    assert side["mapping_status"] == "saved_line_does_not_match_snapshot"
    assert side["matched_rule_id"] is None
    assert side["policy_rule_id"] == "INTENDED"


def test_stale_operational_inventory_does_not_receive_a_verified_mapping(tmp_path: Path):
    report, rules, snapshot = _fixture(tmp_path)
    rules.loc[rules["rule_id"] == "ACTUAL", "action"] = "deny"
    refresh_saved_batfish_evidence(report, rules, snapshot)
    side = report["findings"][0]["evidence"][0]["firewall_a"]
    assert side["matched_rule_id"] is None
    assert side["mapping_status"] == "operational_rule_does_not_match_snapshot"


def test_duplicate_operational_scope_is_rejected(tmp_path: Path):
    report, rules, snapshot = _fixture(tmp_path)
    duplicate = pd.concat([rules, rules.iloc[[0]]], ignore_index=True)
    with pytest.raises(ValueError, match="Ambiguous operational rule sequence"):
        refresh_saved_batfish_evidence(report, duplicate, snapshot)


def test_policy_assumptions_do_not_claim_host_delivery_or_business_allowlist(tmp_path: Path):
    report, rules, snapshot = _fixture(tmp_path)
    report["findings"].extend([
        {
            "category_id": "P07", "subject_ids": ["BROAD"], "status": "candidate",
            "evidence": [{"kind": "batfish_overly_permissive_witness"}],
        },
        {
            "category_id": "P09", "subject_ids": ["PERMITTING"], "status": "confirmed",
            "evidence": [{
                "kind": "batfish_modeled_reachability", "source_zone": "GUEST",
                "destination_zone": "DATABASE", "trace_summary": "EXITS_NETWORK\\n...",
            }],
        },
    ])
    refresh_saved_batfish_evidence(report, rules, snapshot)
    broad = report["findings"][1]
    segmentation = report["findings"][2]
    assert broad["status"] == "candidate"
    assert broad["evidence"][0]["business_requirement_complement_checked"] is False
    assert segmentation["status"] == "confirmed"
    assert segmentation["evidence"][0]["modeled_dispositions"] == ["EXITS_NETWORK"]
    assert segmentation["evidence"][0]["host_or_service_delivery_verified"] is False
