"""Explicit, local-backend-only Pybatfish adapter with genuine P02-P10 analyses."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import pandas as pd
import requests
from pybatfish.client.session import Session
from pybatfish.datamodel import HeaderConstraints, PathConstraints
from pybatfish.exception import BatfishException

from fpi.adapters.cisco_ios import render_acl
from fpi.ingestion.dataset import DatasetBundle

BATFISH_UNAVAILABLE_MESSAGE = "Not assessed — Batfish backend unavailable."
EXPLICIT_DEFAULT_DENY_SEQ = 999999
_SEQ_PREFIX_RE = re.compile(r"^\s*(\d+)\s+")
_REPO_ROOT = Path(__file__).resolve().parents[3]


def _portable_path(path: Path) -> str:
    resolved = path.expanduser().resolve()
    try:
        return Path(os.path.relpath(resolved, _REPO_ROOT)).as_posix()
    except ValueError:
        return resolved.as_posix()


def _local_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _connection(host: str | None, port: int | None) -> tuple[str, int]:
    selected_host = host or os.environ.get("BATFISH_HOST", "localhost")
    selected_port = port if port is not None else int(os.environ.get("BATFISH_PORT", "9996"))
    if not _local_host(selected_host):
        raise ValueError("This adapter permits loopback Batfish connections only.")
    if not 1 <= selected_port <= 65535:
        raise ValueError("Batfish port must be between 1 and 65535.")
    return selected_host, selected_port


def check_backend(host: str | None = None, port: int | None = None) -> dict[str, Any]:
    """Check the explicitly configured local backend without inventing a fallback."""
    selected_host, selected_port = _connection(host, port)
    try:
        with socket.create_connection((selected_host, selected_port), timeout=1.5):
            pass
    except OSError as error:
        return {
            "engine": "pybatfish",
            "status": "unavailable",
            "endpoint": f"{selected_host}:{selected_port}",
            "error": f"{type(error).__name__}: {error}",
        }
    session = Session(host=selected_host, port=selected_port, load_questions=False, timeout=5.0)
    try:
        versions = session.get_component_versions()
    except (BatfishException, requests.RequestException, OSError) as error:
        return {
            "engine": "pybatfish",
            "status": "unavailable",
            "endpoint": f"{selected_host}:{selected_port}",
            "error": f"{type(error).__name__}: {error}",
        }
    return {
        "engine": "pybatfish",
        "status": "available",
        "endpoint": f"{selected_host}:{selected_port}",
        "component_versions": versions,
    }


def _records(frame: pd.DataFrame) -> list[dict[str, Any]]:
    def convert(value: Any) -> Any:
        if isinstance(value, (list, tuple, set)):
            return [convert(v) for v in value]
        if isinstance(value, dict):
            return {str(k): convert(v) for k, v in value.items()}
        try:
            if pd.isna(value):
                return None
        except (TypeError, ValueError):
            pass
        if hasattr(value, "isoformat"):
            return value.isoformat()
        if hasattr(value, "item"):
            return value.item()
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    records = []
    for row in frame.to_dict("records"):
        records.append({str(key): convert(value) for key, value in row.items()})
    return records


def inspect_snapshot_manifest(snapshot_directory: Path | str) -> dict[str, Any]:
    """Read local snapshot metadata without claiming or performing Batfish validation."""
    directory = Path(snapshot_directory).expanduser().resolve()
    if not directory.is_dir():
        return {
            "snapshot_directory": _portable_path(directory),
            "directory_exists": False,
            "manifest_present": False,
            "config_file_count": 0,
            "config_files": [],
            "verification_status": "missing_snapshot_directory",
            "unsupported_cases": [],
            "display_status": BATFISH_UNAVAILABLE_MESSAGE,
        }
    configs_subdir = directory / "configs"
    if configs_subdir.is_dir():
        config_files = sorted(f"configs/{path.name}" for path in configs_subdir.glob("*.cfg"))
    else:
        config_files = sorted(path.name for path in directory.glob("*.cfg"))
    manifest_path = directory / "export_manifest.json"
    if not manifest_path.is_file():
        return {
            "snapshot_directory": _portable_path(directory),
            "directory_exists": True,
            "manifest_present": False,
            "config_file_count": len(config_files),
            "config_files": config_files,
            "verification_status": "unverified",
            "unsupported_cases": [],
            "verification_note": "No export_manifest.json found; snapshot has not been parsed.",
        }
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return {
        "snapshot_directory": _portable_path(directory),
        "directory_exists": True,
        "manifest_present": True,
        "dataset_id": manifest.get("dataset_id"),
        "export_format": manifest.get("export_format"),
        "snapshot_layout": manifest.get("snapshot_layout", "root"),
        "routing_protocol": manifest.get("routing_protocol"),
        "config_file_count": len(config_files),
        "config_files": config_files,
        "exported_files": list(manifest.get("exported_files", [])),
        "default_action": manifest.get("default_action"),
        "interface_attachment": manifest.get("interface_attachment"),
        "temporary_rules_exported": list(manifest.get("temporary_rules_exported", [])),
        "verification_status": manifest.get("verification_status", "unverified"),
        "verification_note": manifest.get(
            "verification_note", "No Batfish parse has been performed."
        ),
        "unsupported_cases": list(manifest.get("unsupported_cases", [])),
    }


def _extract_sequence(line_text: str) -> int | None:
    match = _SEQ_PREFIX_RE.match(str(line_text))
    return int(match.group(1)) if match else None


def _snapshot_acl_lines(directory: Path | str) -> dict[tuple[str, str, int], str]:
    """Index actual config text by hostname, ACL and IOS sequence (not line index)."""
    directory = Path(directory)
    config_directory = directory / "configs"
    if not config_directory.is_dir():
        config_directory = directory
    result: dict[tuple[str, str, int], str] = {}
    for path in sorted(config_directory.glob("*.cfg")):
        lines = path.read_text(encoding="utf-8").splitlines()
        hostname = next(
            (line.strip().split(maxsplit=1)[1] for line in lines
             if line.strip().startswith("hostname ")),
            path.stem,
        ).lower()
        acl: str | None = None
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("ip access-list extended "):
                acl = stripped.removeprefix("ip access-list extended ")
                continue
            if stripped == "!" or (line and not line[0].isspace()):
                acl = None
            sequence = _extract_sequence(line) if acl else None
            if sequence is not None:
                key = (hostname, str(acl), sequence)
                if key in result:
                    raise ValueError(f"Ambiguous snapshot ACL sequence: {key}")
                result[key] = " ".join(stripped.split())
    return result


def _enabled_rule_index(
    rules: pd.DataFrame,
) -> dict[tuple[str, str, int], dict[str, Any]]:
    result: dict[tuple[str, str, int], dict[str, Any]] = {}
    for row in rules.to_dict("records"):
        if str(row.get("enabled", "")).lower() not in {"true", "1"}:
            continue
        key = (
            str(row["firewall_id"]).lower(),
            str(row["acl_id"]),
            int(row["sequence_number"]),
        )
        if key in result:
            raise ValueError(f"Ambiguous operational rule sequence: {key}")
        result[key] = row
    return result


def _resolve_matched_rule(
    node: str,
    acl: str,
    line: str,
    rule_index: dict[tuple[str, str, int], dict[str, Any]],
    snapshot_lines: dict[tuple[str, str, int], str],
    snapshot: str,
) -> dict[str, Any]:
    """Fail closed unless saved/live line, config and inventory agree in the same scope."""
    sequence = _extract_sequence(line)
    result: dict[str, Any] = {
        "matched_rule_id": None,
        "matched_sequence_number": sequence,
        "mapping_scope": {"snapshot": snapshot, "node": node.lower(), "filter": acl},
        "mapping_status": "unmapped_non_sequence_line",
    }
    if sequence is None:
        return result
    key = (node.lower(), acl, sequence)
    config_line = snapshot_lines.get(key)
    if config_line is None:
        result["mapping_status"] = "snapshot_line_missing"
        return result
    if " ".join(line.split()) != config_line:
        result["mapping_status"] = "saved_line_does_not_match_snapshot"
        return result
    rule = rule_index.get(key)
    if rule is None:
        result["mapping_status"] = (
            "explicit_default_deny"
            if config_line == f"{EXPLICIT_DEFAULT_DENY_SEQ} deny ip any any"
            else "operational_rule_missing"
        )
        return result
    # Expiry affects eligibility for review, not the text of an exported static ACL line.
    renderable = {**rule, "enabled": True, "temporary": False}
    for name in ("destination_port_start", "destination_port_end"):
        if pd.isna(renderable.get(name)):
            renderable[name] = None
    try:
        expected = render_acl(acl, [renderable]).splitlines()[1].strip()
    except (ValueError, KeyError, TypeError):
        result["mapping_status"] = "operational_rule_not_renderable"
        return result
    if " ".join(expected.split()) != config_line:
        result["mapping_status"] = "operational_rule_does_not_match_snapshot"
        return result
    result.update(
        matched_rule_id=str(rule["rule_id"]),
        mapping_status="matched",
        mapping_source="snapshot_config_and_operational_rule_inventory",
    )
    return result


def _cross_firewall_side(
    policy_rule: dict[str, Any],
    answer: dict[str, Any],
    rule_index: dict[tuple[str, str, int], dict[str, Any]],
    snapshot_lines: dict[tuple[str, str, int], str],
    snapshot: str,
) -> dict[str, Any]:
    node = str(policy_rule["firewall_id"]).lower()
    acl = str(policy_rule["acl_id"])
    line = str(answer.get("Line_Content", ""))
    return {
        "policy_rule_id": str(policy_rule["rule_id"]),
        "node": node,
        "filter": acl,
        "action": str(answer.get("Action", "")).upper(),
        "matched_line": line,
        "flow": str(answer.get("Flow", "")),
        **_resolve_matched_rule(node, acl, line, rule_index, snapshot_lines, snapshot),
    }


def _clarify_policy_context(finding: dict[str, Any]) -> None:
    """Keep witness observations distinct from the Python policy assumptions."""
    for evidence in finding.get("evidence", []):
        if evidence.get("kind") == "batfish_overly_permissive_witness":
            evidence["policy_basis"] = "broad_scope_heuristic_with_approved_exception_lookup"
            evidence["business_requirement_complement_checked"] = False
            evidence["heuristic"] = (
                "source or destination /0; or protocol ip with both prefix lengths <=16; "
                "enabled permit without a linked approved exception"
            )
            finding["summary"] = (
                f"Batfish found a packet reaching broad permit rule "
                f"{', '.join(finding.get('subject_ids', []))}. Python flagged its configured "
                "scope and found no linked approved exception. This is a review candidate; "
                "excess access against a complete business allowlist has not been proved."
            )
        elif evidence.get("kind") == "batfish_modeled_reachability":
            evidence["policy_basis"] = "implemented_zone_trust_baseline"
            evidence["policy_sources"] = [
                "network_zones.csv: trust_level",
                "firewall_rules.csv: security_policy_id of the permitting rule",
                "security_policies.json: approved policy IDs and types",
            ]
            evidence["authorization_check"] = (
                "Any linked approved_exception or security_requirement suppresses a finding; "
                "the policy record does not define a complete packet-level allowlist."
            )
            evidence["modeled_dispositions"] = sorted(set(re.findall(
                r"\b(EXITS_NETWORK|DELIVERED_TO_SUBNET|ACCEPTED)\b",
                str(evidence.get("trace_summary", "")),
            )))
            evidence["host_or_service_delivery_verified"] = False
            finding["summary"] = (
                f"Batfish found a successful modeled forwarding path from low-trust zone "
                f"{evidence.get('source_zone')} toward high-trust zone "
                f"{evidence.get('destination_zone')}. The permitting rule has no linked "
                "approved policy, violating the implemented trust baseline. This does not "
                "verify delivery to a destination host or application service."
            )


def refresh_saved_batfish_evidence(
    report: dict[str, Any],
    rules: pd.DataFrame,
    snapshot_directory: Path | str,
) -> dict[str, Any]:
    """Clarify archived evidence in place using saved answers; never call a backend.

    Policy-linked subjects remain stable. Matched rule IDs are derived only when the
    saved line agrees with both the supplied snapshot and operational inventory.
    The returned audit describes a reporting correction, not a fresh assessment.
    """
    rule_index = _enabled_rule_index(rules)
    snapshot_lines = _snapshot_acl_lines(snapshot_directory)
    snapshot = str(report.get("batfish", report).get("snapshot", "unrecorded"))
    revised: dict[str, dict[str, Any]] = {}
    visited: set[int] = set()

    def visit(value: Any) -> None:
        if not isinstance(value, (dict, list)) or id(value) in visited:
            return
        visited.add(id(value))
        if isinstance(value, list):
            for item in value:
                visit(item)
            return
        if value.get("category_id") in {"P07", "P09"}:
            _clarify_policy_context(value)
        if value.get("category_id") == "P10" and isinstance(value.get("evidence"), list):
            matched_ids: set[str] = set()
            mappings: list[dict[str, Any]] = []
            for evidence in value["evidence"]:
                if evidence.get("kind") != "batfish_cross_firewall_test_filters":
                    continue
                for name in ("firewall_a", "firewall_b"):
                    side = evidence.get(name, {})
                    policy_id = side.get("policy_rule_id", side.get("rule_id"))
                    if policy_id is not None:
                        side["policy_rule_id"] = str(policy_id)
                    side.pop("rule_id", None)
                    mapping = _resolve_matched_rule(
                        str(side.get("node", "")), str(side.get("filter", "")),
                        str(side.get("matched_line", "")), rule_index, snapshot_lines, snapshot,
                    )
                    side.update(mapping)
                    if mapping["matched_rule_id"]:
                        matched_ids.add(mapping["matched_rule_id"])
                    mappings.append({"policy_rule_id": policy_id, **mapping})
                evidence["comparison_scope"] = "one_shared_test_packet_per_policy_rule_pair"
                evidence["policy_linkage_assumption"] = (
                    "Rules linked to the same approved security requirement are expected "
                    "to agree on their overlapping packet scope."
                )
            value["effective_rule_ids"] = sorted(matched_ids)
            value["subject_role"] = "policy_linked_rules"
            value["summary"] = value.get("summary", "").replace(
                "the same test flow.",
                "one shared test packet. Policy-linked rules and effective matching rules "
                "are identified separately in the evidence.",
            )
            revised[str(value.get("finding_id", "P10"))] = {
                "finding_id": value.get("finding_id"), "mappings": mappings,
            }
        if isinstance(value.get("cross_firewall_checks"), list):
            for check in value["cross_firewall_checks"]:
                check["rule_id_role"] = "policy_linked_rules"
                check["comparison_scope"] = "one_shared_test_packet_per_policy_rule_pair"
                check["agreement_proves_complete_equivalence"] = False
        for item in list(value.values()):
            visit(item)

    visit(report)
    return {
        "method": "offline_saved_evidence_mapping",
        "new_batfish_queries": 0,
        "snapshot_directory": _portable_path(Path(snapshot_directory)),
        "corrected_p10_findings": list(revised.values()),
    }


def _parse_source_node_filter(source_entry: str) -> tuple[str, str]:
    text = str(source_entry)
    if ":" in text:
        node_part, filter_part = text.split(":", 1)
        return node_part.strip().lower(), filter_part.strip()
    return "", text.strip()


def _rule_headers(rule: dict[str, Any]) -> HeaderConstraints:
    proto = str(rule["protocol"]).lower()
    kwargs: dict[str, Any] = {
        "srcIps": str(rule["source_cidr"]),
        "dstIps": str(rule["destination_cidr"]),
    }
    if proto in {"tcp", "udp", "icmp"}:
        kwargs["ipProtocols"] = [proto.upper()]
    start = rule.get("destination_port_start")
    end = rule.get("destination_port_end")
    if proto in {"tcp", "udp"} and pd.notna(start) and pd.notna(end):
        s_port, e_port = int(start), int(end)
        kwargs["dstPorts"] = str(s_port) if s_port == e_port else f"{s_port}-{e_port}"
    return HeaderConstraints(**kwargs)


def _rules_overlap_structurally(r1: dict[str, Any], r2: dict[str, Any]) -> bool:
    """Fast pre-filter before Batfish SMT queries; never emits a finding without Batfish proof."""
    p1, p2 = str(r1["protocol"]).lower(), str(r2["protocol"]).lower()
    if p1 != "ip" and p2 != "ip" and p1 != p2:
        return False
    s1 = ipaddress.IPv4Network(str(r1["source_cidr"]), strict=True)
    s2 = ipaddress.IPv4Network(str(r2["source_cidr"]), strict=True)
    if not s1.overlaps(s2):
        return False
    d1 = ipaddress.IPv4Network(str(r1["destination_cidr"]), strict=True)
    d2 = ipaddress.IPv4Network(str(r2["destination_cidr"]), strict=True)
    if not d1.overlaps(d2):
        return False
    if p1 in {"tcp", "udp"} and p2 in {"tcp", "udp"}:
        ps1, pe1 = r1.get("destination_port_start"), r1.get("destination_port_end")
        ps2, pe2 = r2.get("destination_port_start"), r2.get("destination_port_end")
        a1, b1 = (int(ps1), int(pe1)) if pd.notna(ps1) and pd.notna(pe1) else (1, 65535)
        a2, b2 = (int(ps2), int(pe2)) if pd.notna(ps2) and pd.notna(pe2) else (1, 65535)
        if b1 < a2 or b2 < a1:
            return False
    return True


def _sample_shared_ip(cidr_a: str, cidr_b: str) -> str | None:
    net_a = ipaddress.IPv4Network(cidr_a, strict=True)
    net_b = ipaddress.IPv4Network(cidr_b, strict=True)
    if not net_a.overlaps(net_b):
        return None
    narrow = net_a if net_a.prefixlen >= net_b.prefixlen else net_b
    if narrow.prefixlen == 32:
        return str(narrow.network_address)
    return str(narrow.network_address + 1)


def _sample_shared_headers(r1: dict[str, Any], r2: dict[str, Any]) -> HeaderConstraints | None:
    if not _rules_overlap_structurally(r1, r2):
        return None
    src_ip = _sample_shared_ip(str(r1["source_cidr"]), str(r2["source_cidr"]))
    dst_ip = _sample_shared_ip(str(r1["destination_cidr"]), str(r2["destination_cidr"]))
    if not src_ip or not dst_ip:
        return None
    p1, p2 = str(r1["protocol"]).lower(), str(r2["protocol"]).lower()
    proto = p2 if p1 == "ip" else p1
    kwargs: dict[str, Any] = {"srcIps": src_ip, "dstIps": dst_ip}
    if proto == "ip":
        kwargs["ipProtocols"] = ["TCP"]
        kwargs["dstPorts"] = "443"
    elif proto == "icmp":
        kwargs["ipProtocols"] = ["ICMP"]
    else:
        kwargs["ipProtocols"] = [proto.upper()]
        ps1, pe1 = r1.get("destination_port_start"), r1.get("destination_port_end")
        ps2, pe2 = r2.get("destination_port_start"), r2.get("destination_port_end")
        a1, b1 = (int(ps1), int(pe1)) if pd.notna(ps1) and pd.notna(pe1) else (1, 65535)
        a2, b2 = (int(ps2), int(pe2)) if pd.notna(ps2) and pd.notna(pe2) else (1, 65535)
        shared_port = max(a1, a2)
        if shared_port > min(b1, b2):
            return None
        kwargs["dstPorts"] = str(shared_port)
    return HeaderConstraints(**kwargs)


def _build_removal_snapshot(
    source_dir: Path,
    dest_dir: Path,
    removals_by_fw_acl: dict[tuple[str, str], set[int]],
) -> None:
    """Copy snapshot and strip candidate redundant ACL sequence lines for differential verify."""
    shutil.copytree(source_dir, dest_dir)
    configs_dir = dest_dir / "configs"
    cfg_paths = (
        list(configs_dir.glob("*.cfg"))
        if configs_dir.is_dir()
        else list(dest_dir.glob("*.cfg"))
    )
    for cfg_path in cfg_paths:
        fw_lower = cfg_path.stem.lower()
        relevant = {
            acl: seqs
            for (fw, acl), seqs in removals_by_fw_acl.items()
            if fw == fw_lower
        }
        if not relevant:
            continue
        out_lines: list[str] = []
        current_acl: str | None = None
        for line in cfg_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("ip access-list extended "):
                current_acl = stripped.split("ip access-list extended ", 1)[1].strip()
                out_lines.append(line)
                continue
            if stripped == "!" or (line and not line[0].isspace()):
                current_acl = None
            if current_acl and current_acl in relevant:
                seq = _extract_sequence(line)
                if seq is not None and seq in relevant[current_acl]:
                    continue
            out_lines.append(line)
        cfg_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")


def parse_snapshot(
    snapshot_directory: Path | str,
    network_name: str,
    snapshot_name: str,
    host: str | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    """Initialize a Batfish snapshot and return actual per-file parse and topology status."""
    directory = Path(snapshot_directory).expanduser().resolve()
    if not directory.is_dir():
        raise FileNotFoundError(f"Batfish snapshot directory does not exist: {directory}")
    snapshot_validation = inspect_snapshot_manifest(directory)
    availability = check_backend(host, port)
    if availability["status"] != "available":
        return {
            **availability,
            "snapshot": snapshot_name,
            "snapshot_directory": _portable_path(directory),
            "snapshot_validation": snapshot_validation,
            "analysis_status": "not_run",
            "display_status": BATFISH_UNAVAILABLE_MESSAGE,
            "reason": "Batfish backend unavailable; no parse was attempted.",
        }
    endpoint = availability["endpoint"]
    selected_host, selected_port = endpoint.rsplit(":", 1)
    session = Session(
        host=selected_host,
        port=int(selected_port),
        load_questions=True,
        timeout=60.0,
    )
    try:
        session.set_network(network_name)
        initialized_name = session.init_snapshot(
            str(directory),
            name=snapshot_name,
            overwrite=True,
        )
        session.set_snapshot(initialized_name)
        parse_frame = session.q.fileParseStatus().answer().frame()
        init_issues = session.q.initIssues().answer().frame()
        parse_warnings = session.q.parseWarning().answer().frame()
        vi_warnings = session.q.viConversionWarning().answer().frame()
        interfaces_frame = session.q.interfaceProperties().answer().frame()
        edges_frame = session.q.layer3Edges().answer().frame()
        routes_frame = session.q.routes().answer().frame()
    except (BatfishException, requests.RequestException, OSError) as error:
        return {
            "engine": "pybatfish",
            "status": "error",
            "endpoint": endpoint,
            "snapshot": snapshot_name,
            "snapshot_directory": _portable_path(directory),
            "snapshot_validation": snapshot_validation,
            "analysis_status": "failed",
            "display_status": "Batfish parse failed.",
            "error": f"{type(error).__name__}: {error}",
        }
    records = _records(parse_frame)
    if not records:
        return {
            "engine": "pybatfish",
            "status": "no_parse_records",
            "endpoint": endpoint,
            "snapshot": snapshot_name,
            "snapshot_directory": _portable_path(directory),
            "snapshot_validation": snapshot_validation,
            "analysis_status": "incomplete",
            "display_status": "Batfish returned no parse records.",
            "parse_results": [],
        }
    status_columns = [column for column in parse_frame.columns if "status" in str(column).lower()]
    statuses = {
        str(value).strip().upper()
        for column in status_columns
        for value in parse_frame[column].dropna().astype(str)
    }
    success_values = {"PASS", "PASSED", "SUCCESS"}
    analysis_status = "parsed" if statuses and statuses <= success_values else "parse_issues"
    snapshot_validation = {
        **snapshot_validation,
        "verification_status": "verified" if analysis_status == "parsed" else "parse_issues",
        "verification_note": (
            f"Verified by Batfish {availability.get('component_versions', {}).get('Batfish', '')}: "
            f"{len(records)} files parsed, {len(init_issues)} init issues, "
            f"{len(parse_warnings)} parse warnings, {len(vi_warnings)} conversion warnings."
        ),
    }
    return {
        "engine": "pybatfish",
        "status": "available",
        "component_versions": availability.get("component_versions", {}),
        "endpoint": endpoint,
        "snapshot": initialized_name,
        "snapshot_directory": _portable_path(directory),
        "snapshot_validation": snapshot_validation,
        "analysis_status": analysis_status,
        "display_status": (
            "Batfish snapshot parsed and verified."
            if analysis_status == "parsed"
            else "Batfish parse completed with issues."
        ),
        "parse_results": records,
        "parse_status_values": sorted(statuses),
        "diagnostics": {
            "init_issues_count": int(len(init_issues)),
            "parse_warnings_count": int(len(parse_warnings)),
            "vi_conversion_warnings_count": int(len(vi_warnings)),
            "interface_count": int(len(interfaces_frame)),
            "layer3_edge_count": int(len(edges_frame)),
            "route_count": int(len(routes_frame)),
            "layer3_edges": _records(edges_frame),
        },
    }


def evaluate_batfish(
    bundle: DatasetBundle,
    snapshot_directory: Path | str,
    network_name: str = "fpi-local",
    snapshot_name: str = "fpi-snapshot",
    host: str | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    """Run genuine Batfish analyses for P02, P03, P04, P05, P07, P09, and P10."""
    started = time.perf_counter()
    parse_result = parse_snapshot(
        snapshot_directory,
        network_name=network_name,
        snapshot_name=snapshot_name,
        host=host,
        port=port,
    )
    if parse_result.get("status") != "available" or parse_result.get("analysis_status") != "parsed":
        parse_result["execution_time_seconds"] = round(time.perf_counter() - started, 6)
        parse_result["findings"] = []
        return parse_result

    endpoint = parse_result["endpoint"]
    selected_host, selected_port = endpoint.rsplit(":", 1)
    session = Session(
        host=selected_host,
        port=int(selected_port),
        load_questions=True,
        timeout=90.0,
    )
    session.set_network(network_name)
    base_snapshot = parse_result["snapshot"]
    session.set_snapshot(base_snapshot)

    # Operational lookups (never ground truth)
    rules_records = bundle.rules.to_dict("records")
    snapshot_lines = _snapshot_acl_lines(snapshot_directory)
    rule_by_key: dict[tuple[str, str, int], dict[str, Any]] = {}
    rules_by_fw_acl: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rules_records:
        if not bool(row["enabled"]):
            continue
        fw_lower = str(row["firewall_id"]).lower()
        acl_id = str(row["acl_id"])
        seq = int(row["sequence_number"])
        rule_by_key[(fw_lower, acl_id, seq)] = row
        rules_by_fw_acl[(fw_lower, acl_id)].append(row)
    for bucket in rules_by_fw_acl.values():
        bucket.sort(key=lambda r: int(r["sequence_number"]))

    approved_exception_policies = {
        str(item["policy_id"])
        for item in bundle.policies.get("policies", [])
        if item.get("status") == "approved" and item.get("policy_type") == "approved_exception"
    }
    approved_requirement_policies = {
        str(item["policy_id"]): item
        for item in bundle.policies.get("policies", [])
        if item.get("status") == "approved" and item.get("policy_type") == "security_requirement"
    }

    findings: list[dict[str, Any]] = []
    questions_executed: list[str] = [
        "fileParseStatus",
        "initIssues",
        "parseWarning",
        "viConversionWarning",
        "interfaceProperties",
        "layer3Edges",
        "routes",
    ]

    # ------------------------------------------------------------------
    # 1. P03 (Fully shadowed rules) + candidate pool for P02 (Redundant)
    # ------------------------------------------------------------------
    flr_frame = session.q.filterLineReachability(ignoreComposites=True).answer().frame()
    questions_executed.append("filterLineReachability")
    unreachable_rule_ids: set[str] = set()
    p02_candidates: list[dict[str, Any]] = []
    default_deny_shadowed_by: dict[tuple[str, str], list[str]] = defaultdict(list)

    for row in _records(flr_frame):
        sources = row.get("Sources") or []
        if not sources:
            continue
        node_lower, acl_id = _parse_source_node_filter(sources[0])
        unreach_line = str(row.get("Unreachable_Line", ""))
        seq = _extract_sequence(unreach_line)
        blocking_lines = [str(line) for line in (row.get("Blocking_Lines") or [])]
        blocking_rule_ids: list[str] = []
        for bl in blocking_lines:
            b_seq = _extract_sequence(bl)
            if b_seq is not None and (node_lower, acl_id, b_seq) in rule_by_key:
                blocking_rule_ids.append(str(rule_by_key[(node_lower, acl_id, b_seq)]["rule_id"]))

        if seq == EXPLICIT_DEFAULT_DENY_SEQ:
            default_deny_shadowed_by[(node_lower, acl_id)].extend(blocking_rule_ids)
            continue
        if seq is None or (node_lower, acl_id, seq) not in rule_by_key:
            continue

        target_rule = rule_by_key[(node_lower, acl_id, seq)]
        rule_id = str(target_rule["rule_id"])
        unreachable_rule_ids.add(rule_id)
        different_action = bool(row.get("Different_Action"))

        findings.append(
            {
                "finding_id": f"FIND-P03-{rule_id}",
                "category_id": "P03",
                "status": "confirmed",
                "severity": "high",
                "confidence": 1.0,
                "subject_ids": [rule_id],
                "summary": (
                    f"Batfish filterLineReachability confirmed rule {rule_id} is completely "
                    f"unreachable on {target_rule['firewall_id']}:{acl_id}, shadowed by "
                    f"{', '.join(blocking_rule_ids) or 'preceding ACL line(s)'}."
                ),
                "evidence": [
                    {
                        "kind": "batfish_filter_line_reachability",
                        "question": "filterLineReachability",
                        "node": node_lower,
                        "filter": acl_id,
                        "unreachable_line": unreach_line,
                        "unreachable_action": row.get("Unreachable_Line_Action"),
                        "blocking_lines": blocking_lines,
                        "blocking_rule_ids": blocking_rule_ids,
                        "different_action": different_action,
                        "reason": row.get("Reason"),
                    }
                ],
                "source_engine": "pybatfish",
            }
        )

        if not different_action:
            p02_candidates.append(
                {
                    "rule": target_rule,
                    "node": node_lower,
                    "acl": acl_id,
                    "seq": seq,
                    "unreachable_line": unreach_line,
                    "blocking_lines": blocking_lines,
                    "blocking_rule_ids": blocking_rule_ids,
                }
            )

    # ------------------------------------------------------------------
    # 2. P02 (Redundant rules) via genuine Batfish differential compareFilters
    # ------------------------------------------------------------------
    p02_diff_summary: dict[str, Any] = {"executed": False, "candidates_tested": len(p02_candidates)}
    if p02_candidates:
        removals: dict[tuple[str, str], set[int]] = defaultdict(set)
        for cand in p02_candidates:
            removals[(cand["node"], cand["acl"])].add(cand["seq"])
        diff_snapshot_name = f"{base_snapshot}-p02-diff"
        with tempfile.TemporaryDirectory(prefix="fpi-bf-p02-") as tmp_dir:
            diff_dir = Path(tmp_dir) / "snapshot"
            _build_removal_snapshot(Path(snapshot_directory).resolve(), diff_dir, removals)
            session.init_snapshot(str(diff_dir), name=diff_snapshot_name, overwrite=True)
            compare_frame = session.q.compareFilters().answer(
                snapshot=diff_snapshot_name,
                reference_snapshot=base_snapshot,
            ).frame()
            questions_executed.append("compareFilters")
            session.delete_snapshot(diff_snapshot_name)
        diff_records = _records(compare_frame)
        differing_filters = {
            (str(rec.get("Node", "")).lower(), str(rec.get("Filter_Name", "")))
            for rec in diff_records
        }
        p02_diff_summary = {
            "executed": True,
            "candidates_tested": len(p02_candidates),
            "differing_flow_rows": len(diff_records),
        }
        for cand in p02_candidates:
            rule_id = str(cand["rule"]["rule_id"])
            if (cand["node"], cand["acl"]) in differing_filters:
                continue
            findings.append(
                {
                    "finding_id": f"FIND-P02-{rule_id}",
                    "category_id": "P02",
                    "status": "candidate",
                    "severity": "medium",
                    "confidence": 0.95,
                    "subject_ids": [rule_id],
                    "summary": (
                        f"Batfish filterLineReachability and differential compareFilters "
                        f"verified that removing same-action rule {rule_id} produces zero "
                        f"filtering behavior change on {cand['rule']['firewall_id']}:"
                        f"{cand['acl']}. "
                        "Classified as candidate pending hit-counter, logging, and owner review."
                    ),
                    "evidence": [
                        {
                            "kind": "batfish_differential_compare_filters",
                            "questions": ["filterLineReachability", "compareFilters"],
                            "node": cand["node"],
                            "filter": cand["acl"],
                            "redundant_line": cand["unreachable_line"],
                            "blocking_lines": cand["blocking_lines"],
                            "blocking_rule_ids": cand["blocking_rule_ids"],
                            "differential_differences_count": 0,
                        }
                    ],
                    "source_engine": "pybatfish",
                }
            )

    # Restore base snapshot explicitly
    session.set_snapshot(base_snapshot)

    # ------------------------------------------------------------------
    # 3. P04 (Partially shadowed rules) & P05 (Conflicting rules)
    #    via Batfish findMatchingFilterLines + searchFilters(matchLine ...)
    # ------------------------------------------------------------------
    p04_emitted: set[str] = set()
    p05_emitted: set[tuple[str, str]] = set()
    used_find_matching = False
    used_search_filters = False

    for (node_lower, acl_id), acl_rules in sorted(rules_by_fw_acl.items()):
        # Pre-identify opposite-action overlapping candidate pairs on same ACL
        candidate_later_rules: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for i, r1 in enumerate(acl_rules):
            for r2 in acl_rules[i + 1 :]:
                if str(r1["action"]).lower() == str(r2["action"]).lower():
                    continue
                if _rules_overlap_structurally(r1, r2):
                    candidate_later_rules[str(r2["rule_id"])].append(r1)

        for r2 in acl_rules:
            r2_id = str(r2["rule_id"])
            if r2_id not in candidate_later_rules:
                continue
            headers_r2 = _rule_headers(r2)
            match_frame = session.q.findMatchingFilterLines(
                nodes=node_lower,
                filters=acl_id,
                headers=headers_r2,
            ).answer().frame()
            used_find_matching = True
            matched_rows = _records(match_frame)

            seq_to_index: dict[int, tuple[int, str, str]] = {}
            for mrow in matched_rows:
                m_line = str(mrow.get("Line", ""))
                m_seq = _extract_sequence(m_line)
                if m_seq is not None and m_seq != EXPLICIT_DEFAULT_DENY_SEQ:
                    seq_to_index[m_seq] = (
                        int(mrow["Line_Index"]),
                        m_line,
                        str(mrow.get("Action", "")),
                    )

            r2_seq = int(r2["sequence_number"])
            if r2_seq not in seq_to_index:
                continue
            r2_idx, r2_line, _ = seq_to_index[r2_seq]

            # Check remaining reachable flow for R2 (needed for P04 partial shadowing)
            r2_remaining_flow: str | None = None
            if r2_id not in unreachable_rule_ids:
                rem_frame = session.q.searchFilters(
                    nodes=node_lower,
                    filters=acl_id,
                    headers=headers_r2,
                    action=f"matchLine {r2_idx}",
                ).answer().frame()
                used_search_filters = True
                rem_rows = _records(rem_frame)
                if rem_rows:
                    r2_remaining_flow = str(rem_rows[0].get("Flow"))

            intercepting_evidence: list[dict[str, Any]] = []
            for r1 in candidate_later_rules[r2_id]:
                r1_id = str(r1["rule_id"])
                r1_seq = int(r1["sequence_number"])
                if r1_seq not in seq_to_index:
                    continue
                r1_idx, r1_line, r1_action = seq_to_index[r1_seq]
                if r1_idx >= r2_idx:
                    continue
                # Ask Batfish for a concrete witness flow in H(R2) intercepted by R1
                int_frame = session.q.searchFilters(
                    nodes=node_lower,
                    filters=acl_id,
                    headers=headers_r2,
                    action=f"matchLine {r1_idx}",
                ).answer().frame()
                used_search_filters = True
                int_rows = _records(int_frame)
                if not int_rows:
                    continue
                witness_flow = str(int_rows[0].get("Flow"))

                # Skip intentional approved-exception overrides for P05
                r1_is_exc = str(r1.get("security_policy_id", "")) in approved_exception_policies
                pair = tuple(sorted([r1_id, r2_id]))
                if not r1_is_exc and pair not in p05_emitted:
                    p05_emitted.add(pair)
                    findings.append(
                        {
                            "finding_id": f"FIND-P05-{pair[0]}-{pair[1]}",
                            "category_id": "P05",
                            "status": "confirmed",
                            "severity": "high",
                            "confidence": 1.0,
                            "subject_ids": list(pair),
                            "summary": (
                                f"Batfish searchFilters confirmed opposing-action conflict between "
                                f"{r1_id} ({r1['action']}, seq {r1_seq}) and {r2_id} "
                                f"({r2['action']}, seq {r2_seq}) on {r2['firewall_id']}:{acl_id}."
                            ),
                            "evidence": [
                                {
                                    "kind": "batfish_search_filters_conflict",
                                    "questions": ["findMatchingFilterLines", "searchFilters"],
                                    "node": node_lower,
                                    "filter": acl_id,
                                    "earlier_rule_id": r1_id,
                                    "earlier_line": r1_line,
                                    "earlier_action": r1_action,
                                    "later_rule_id": r2_id,
                                    "later_line": r2_line,
                                    "later_action": str(r2["action"]).upper(),
                                    "conflict_witness_flow": witness_flow,
                                }
                            ],
                            "source_engine": "pybatfish",
                        }
                    )

                intercepting_evidence.append(
                    {
                        "earlier_rule_id": r1_id,
                        "earlier_line": r1_line,
                        "earlier_action": r1_action,
                        "intercepted_witness_flow": witness_flow,
                    }
                )

            # P04: earlier opposite-action rule intercepts part of R2 AND R2 still matches packets
            if intercepting_evidence and r2_remaining_flow and r2_id not in p04_emitted:
                p04_emitted.add(r2_id)
                earlier_ids = [item["earlier_rule_id"] for item in intercepting_evidence]
                findings.append(
                    {
                        "finding_id": f"FIND-P04-{r2_id}",
                        "category_id": "P04",
                        "status": "candidate",
                        "severity": "medium",
                        "confidence": 0.95,
                        "subject_ids": [r2_id],
                        "summary": (
                            f"Batfish searchFilters proved partial shadowing on {r2_id} "
                            f"({r2['firewall_id']}:{acl_id}): earlier opposing-action rule(s) "
                            f"{', '.join(earlier_ids)} intercept part of its match space while "
                            "remaining packets still reach this rule."
                        ),
                        "evidence": [
                            {
                                "kind": "batfish_partial_shadowing",
                                "questions": ["findMatchingFilterLines", "searchFilters"],
                                "node": node_lower,
                                "filter": acl_id,
                                "rule_id": r2_id,
                                "rule_line": r2_line,
                                "remaining_reachable_witness_flow": r2_remaining_flow,
                                "intercepting_rules": intercepting_evidence,
                            }
                        ],
                        "source_engine": "pybatfish",
                    }
                )

    # ------------------------------------------------------------------
    # 4. P07 (Overly permissive rules) via Batfish searchFilters + policy context
    # ------------------------------------------------------------------
    for row in rules_records:
        if not bool(row["enabled"]) or str(row["action"]).lower() != "permit":
            continue
        rule_id = str(row["rule_id"])
        policy_id = str(row.get("security_policy_id", ""))
        if policy_id in approved_exception_policies:
            continue
        src_net = ipaddress.IPv4Network(str(row["source_cidr"]), strict=True)
        dst_net = ipaddress.IPv4Network(str(row["destination_cidr"]), strict=True)
        proto = str(row["protocol"]).lower()
        is_wildcard_any = src_net.prefixlen == 0 or dst_net.prefixlen == 0
        is_broad_all_ip = proto == "ip" and src_net.prefixlen <= 16 and dst_net.prefixlen <= 16
        if not (is_wildcard_any or is_broad_all_ip):
            continue

        node_lower = str(row["firewall_id"]).lower()
        acl_id = str(row["acl_id"])
        seq = int(row["sequence_number"])
        match_frame = session.q.findMatchingFilterLines(
            nodes=node_lower,
            filters=acl_id,
            headers=_rule_headers(row),
            action="permit",
        ).answer().frame()
        used_find_matching = True
        line_idx: int | None = None
        line_text = ""
        for mrow in _records(match_frame):
            if _extract_sequence(str(mrow.get("Line", ""))) == seq:
                line_idx = int(mrow["Line_Index"])
                line_text = str(mrow["Line"])
                break
        if line_idx is None:
            continue

        sf_frame = session.q.searchFilters(
            nodes=node_lower,
            filters=acl_id,
            headers=_rule_headers(row),
            action=f"matchLine {line_idx}",
        ).answer().frame()
        used_search_filters = True
        sf_rows = _records(sf_frame)
        if not sf_rows:
            continue
        shadows_default_deny = rule_id in default_deny_shadowed_by.get((node_lower, acl_id), [])
        findings.append(
            {
                "finding_id": f"FIND-P07-{rule_id}",
                "category_id": "P07",
                "status": "candidate",
                "severity": "high",
                "confidence": 0.90,
                "subject_ids": [rule_id],
                "summary": (
                    f"Batfish searchFilters verified that {rule_id} on {row['firewall_id']}:"
                    f"{acl_id} permits unrestricted/broad traffic ({row['source_cidr']} -> "
                    f"{row['destination_cidr']}, protocol {proto}) without an approved exception "
                    "policy."
                    + (
                        " Batfish filterLineReachability also shows this rule shadows the "
                        "explicit default-deny tail."
                        if shadows_default_deny
                        else ""
                    )
                ),
                "evidence": [
                    {
                        "kind": "batfish_overly_permissive_witness",
                        "questions": (
                            ["findMatchingFilterLines", "searchFilters", "filterLineReachability"]
                            if shadows_default_deny
                            else ["findMatchingFilterLines", "searchFilters"]
                        ),
                        "node": node_lower,
                        "filter": acl_id,
                        "line": line_text,
                        "witness_flow": str(sf_rows[0].get("Flow")),
                        "shadows_explicit_default_deny": shadows_default_deny,
                        "approved_exception_present": False,
                        "supplementary_engine": "fpi-policy-context",
                    }
                ],
                "source_engine": "pybatfish+policy-context",
            }
        )

    # ------------------------------------------------------------------
    # 5. P09 (Segmentation violations) via genuine Batfish reachability + testFilters
    # ------------------------------------------------------------------
    intf_frame = session.q.interfaceProperties(
        properties="Primary_Address,Incoming_Filter_Name,Active"
    ).answer().frame()
    zone_location: dict[str, tuple[str, str, str]] = {}
    zone_records = bundle.zones.to_dict("records")
    for irow in _records(intf_frame):
        primary = irow.get("Primary_Address")
        if not primary or "/" not in str(primary):
            continue
        iface_net = ipaddress.IPv4Interface(str(primary)).network
        iface_str = str(irow.get("Interface", ""))
        if "[" not in iface_str or not iface_str.endswith("]"):
            continue
        node_name, intf_name = iface_str[:-1].split("[", 1)
        in_filter = str(irow.get("Incoming_Filter_Name") or "")
        for zone in zone_records:
            znet = ipaddress.IPv4Network(str(zone["cidr"]), strict=True)
            if iface_net == znet:
                zone_location[str(zone["zone_id"])] = (node_name.lower(), intf_name, in_filter)

    low_trust_zones = [
        z for z in zone_records if str(z.get("trust_level", "")).lower() == "low"
    ]
    high_trust_zones = [
        z for z in zone_records if str(z.get("trust_level", "")).lower() == "high"
    ]

    segmentation_checks: list[dict[str, Any]] = []
    used_reachability = False
    used_test_filters = False
    p09_emitted: set[str] = set()

    for src_zone in low_trust_zones:
        src_zid = str(src_zone["zone_id"])
        if src_zid not in zone_location:
            continue
        src_node, src_intf, src_in_filter = zone_location[src_zid]
        start_loc = f"@enter({src_node}[{src_intf}])"
        for dst_zone in high_trust_zones:
            dst_zid = str(dst_zone["zone_id"])
            reach_frame = session.q.reachability(
                pathConstraints=PathConstraints(startLocation=start_loc),
                headers=HeaderConstraints(
                    srcIps=str(src_zone["cidr"]),
                    dstIps=str(dst_zone["cidr"]),
                ),
                actions="SUCCESS",
            ).answer().frame()
            used_reachability = True
            reach_rows = _records(reach_frame)
            if not reach_rows:
                segmentation_checks.append(
                    {
                        "source_zone": src_zid,
                        "destination_zone": dst_zid,
                        "start_location": start_loc,
                        "reachable": False,
                        "status": "blocked_verified",
                    }
                )
                continue

            sample_flow_obj = reach_frame["Flow"].iloc[0]
            sample_trace_str = str(reach_rows[0].get("Traces", ""))
            sample_flow_str = str(sample_flow_obj)

            # Identify exact permitting ACL line via Batfish testFilters on the witness flow
            permitting_rule: dict[str, Any] | None = None
            matched_line_text = ""
            if src_in_filter:
                flow_headers = HeaderConstraints(
                    srcIps=str(sample_flow_obj.srcIp),
                    dstIps=str(sample_flow_obj.dstIp),
                    ipProtocols=[str(sample_flow_obj.ipProtocol)],
                    dstPorts=(
                        str(sample_flow_obj.dstPort)
                        if getattr(sample_flow_obj, "dstPort", None) is not None
                        else None
                    ),
                )
                tf_frame = session.q.testFilters(
                    nodes=src_node,
                    filters=src_in_filter,
                    headers=flow_headers,
                ).answer().frame()
                used_test_filters = True
                tf_rows = _records(tf_frame)
                if tf_rows and str(tf_rows[0].get("Action", "")).upper() == "PERMIT":
                    matched_line_text = str(tf_rows[0].get("Line_Content", ""))
                    matched_seq = _extract_sequence(matched_line_text)
                    if matched_seq is not None:
                        permitting_rule = rule_by_key.get((src_node, src_in_filter, matched_seq))

            authorized = False
            rule_id = str(permitting_rule["rule_id"]) if permitting_rule else f"{src_zid}-{dst_zid}"
            if permitting_rule:
                pol_id = str(permitting_rule.get("security_policy_id", ""))
                authorized = (
                    pol_id in approved_exception_policies
                    or pol_id in approved_requirement_policies
                )

            segmentation_checks.append(
                {
                    "source_zone": src_zid,
                    "destination_zone": dst_zid,
                    "start_location": start_loc,
                    "reachable": True,
                    "witness_flow": sample_flow_str,
                    "permitting_rule_id": rule_id,
                    "authorized_by_policy": authorized,
                    "status": "authorized_exception" if authorized else "violation_confirmed",
                }
            )

            if not authorized and rule_id not in p09_emitted:
                p09_emitted.add(rule_id)
                findings.append(
                    {
                        "finding_id": f"FIND-P09-{rule_id}",
                        "category_id": "P09",
                        "status": "confirmed",
                        "severity": "critical",
                        "confidence": 1.0,
                        "subject_ids": [rule_id],
                        "summary": (
                            f"Batfish end-to-end reachability confirmed unauthorized traffic "
                            f"from low-trust zone {src_zid} ({src_zone['cidr']}) to high-trust "
                            f"zone {dst_zid} ({dst_zone['cidr']}), permitted by {rule_id}."
                        ),
                        "evidence": [
                            {
                                "kind": "batfish_modeled_reachability",
                                "questions": ["reachability", "testFilters"],
                                "source_zone": src_zid,
                                "destination_zone": dst_zid,
                                "start_location": start_loc,
                                "witness_flow": sample_flow_str,
                                "permitting_filter": f"{src_node}:{src_in_filter}",
                                "permitting_line": matched_line_text,
                                "trace_summary": sample_trace_str[:800],
                                "supplementary_engine": "fpi-zone-trust-policy",
                            }
                        ],
                        "source_engine": "pybatfish+policy-context",
                    }
                )

    # Also verify approved DR path (e.g. BACKUP -> SERVER) for audit visibility without false alarms
    for pol_rule in rules_records:
        pol_id = str(pol_rule.get("security_policy_id", ""))
        if pol_id not in approved_requirement_policies:
            continue
        src_net = ipaddress.IPv4Network(str(pol_rule["source_cidr"]), strict=True)
        dst_net = ipaddress.IPv4Network(str(pol_rule["destination_cidr"]), strict=True)
        matched_src_z = next(
            (str(z["zone_id"]) for z in zone_records if str(z["cidr"]) == str(src_net)), None
        )
        matched_dst_z = next(
            (str(z["zone_id"]) for z in zone_records if str(z["cidr"]) == str(dst_net)), None
        )
        if matched_src_z and matched_dst_z and matched_src_z in zone_location:
            s_node, s_intf, _ = zone_location[matched_src_z]
            dr_frame = session.q.reachability(
                pathConstraints=PathConstraints(startLocation=f"@enter({s_node}[{s_intf}])"),
                headers=_rule_headers(pol_rule),
                actions="SUCCESS",
            ).answer().frame()
            used_reachability = True
            segmentation_checks.append(
                {
                    "source_zone": matched_src_z,
                    "destination_zone": matched_dst_z,
                    "start_location": f"@enter({s_node}[{s_intf}])",
                    "reachable": bool(len(dr_frame)),
                    "permitting_rule_id": str(pol_rule["rule_id"]),
                    "policy_id": pol_id,
                    "authorized_by_policy": True,
                    "status": "approved_requirement_verified",
                }
            )

    # ------------------------------------------------------------------
    # 6. P10 (Cross-firewall inconsistencies) via Batfish testFilters
    # ------------------------------------------------------------------
    policy_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rules_records:
        if not bool(row["enabled"]):
            continue
        pol_id = str(row.get("security_policy_id", ""))
        if pol_id in approved_requirement_policies:
            policy_groups[pol_id].append(row)

    cross_firewall_checks: list[dict[str, Any]] = []
    p10_emitted: set[tuple[str, str]] = set()
    for pol_id, pol_rules in sorted(policy_groups.items()):
        if len({str(r["firewall_id"]) for r in pol_rules}) < 2:
            continue
        ordered_pol = sorted(pol_rules, key=lambda r: str(r["rule_id"]))
        for i, r_a in enumerate(ordered_pol):
            for r_b in ordered_pol[i + 1 :]:
                if str(r_a["firewall_id"]) == str(r_b["firewall_id"]):
                    continue
                shared_headers = _sample_shared_headers(r_a, r_b)
                if shared_headers is None:
                    continue
                node_a, acl_a = str(r_a["firewall_id"]).lower(), str(r_a["acl_id"])
                node_b, acl_b = str(r_b["firewall_id"]).lower(), str(r_b["acl_id"])
                tf_a = _records(
                    session.q.testFilters(
                        nodes=node_a, filters=acl_a, headers=shared_headers
                    ).answer().frame()
                )
                tf_b = _records(
                    session.q.testFilters(
                        nodes=node_b, filters=acl_b, headers=shared_headers
                    ).answer().frame()
                )
                used_test_filters = True
                if not tf_a or not tf_b:
                    continue
                act_a = str(tf_a[0].get("Action", "")).upper()
                act_b = str(tf_b[0].get("Action", "")).upper()
                pair = tuple(sorted([str(r_a["rule_id"]), str(r_b["rule_id"])]))
                consistent = act_a == act_b
                side_a = _cross_firewall_side(
                    r_a, tf_a[0], rule_by_key, snapshot_lines, str(base_snapshot)
                )
                side_b = _cross_firewall_side(
                    r_b, tf_b[0], rule_by_key, snapshot_lines, str(base_snapshot)
                )
                cross_firewall_checks.append(
                    {
                        "policy_id": pol_id,
                        "rule_ids": list(pair),
                        "rule_id_role": "policy_linked_rules",
                        "firewalls": [str(r_a["firewall_id"]), str(r_b["firewall_id"])],
                        "effective_actions": {
                            str(r_a["firewall_id"]): act_a,
                            str(r_b["firewall_id"]): act_b,
                        },
                        "consistent": consistent,
                        "comparison_scope": "one_shared_test_packet_per_policy_rule_pair",
                        "agreement_proves_complete_equivalence": False,
                    }
                )
                if not consistent and pair not in p10_emitted:
                    p10_emitted.add(pair)
                    findings.append(
                        {
                            "finding_id": f"FIND-P10-{pair[0]}-{pair[1]}",
                            "category_id": "P10",
                            "status": "confirmed",
                            "severity": "high",
                            "confidence": 1.0,
                            "subject_ids": list(pair),
                            "subject_role": "policy_linked_rules",
                            "effective_rule_ids": sorted({
                                side["matched_rule_id"] for side in (side_a, side_b)
                                if side["matched_rule_id"] is not None
                            }),
                            "summary": (
                                f"Batfish testFilters confirmed cross-firewall policy "
                                f"inconsistency for {pol_id}: {r_a['firewall_id']}:{acl_a} "
                                f"effectively {act_a}s while {r_b['firewall_id']}:{acl_b} "
                                f"effectively {act_b}s one shared test packet. Policy-linked "
                                "rules and effective matching rules are identified separately "
                                "in the evidence."
                            ),
                            "evidence": [
                                {
                                    "kind": "batfish_cross_firewall_test_filters",
                                    "question": "testFilters",
                                    "policy_id": pol_id,
                                    "firewall_a": side_a,
                                    "firewall_b": side_b,
                                    "supplementary_engine": "fpi-policy-linkage",
                                    "comparison_scope": (
                                        "one_shared_test_packet_per_policy_rule_pair"
                                    ),
                                    "policy_linkage_assumption": (
                                        "Rules linked to the same approved security requirement "
                                        "are expected to agree on their overlapping packet scope."
                                    ),
                                }
                            ],
                            "source_engine": "pybatfish+policy-context",
                        }
                    )

    if used_find_matching:
        questions_executed.append("findMatchingFilterLines")
    if used_search_filters:
        questions_executed.append("searchFilters")
    if used_reachability:
        questions_executed.append("reachability")
    if used_test_filters:
        questions_executed.append("testFilters")

    for finding in findings:
        _clarify_policy_context(finding)
    findings.sort(key=lambda item: item["finding_id"])
    elapsed = round(time.perf_counter() - started, 6)

    return {
        **parse_result,
        "execution_time_seconds": elapsed,
        "questions_executed": questions_executed,
        "categories_evaluated": ["P02", "P03", "P04", "P05", "P07", "P09", "P10"],
        "p02_differential_verification": p02_diff_summary,
        "segmentation_checks": segmentation_checks,
        "cross_firewall_checks": cross_firewall_checks,
        "findings": findings,
    }
