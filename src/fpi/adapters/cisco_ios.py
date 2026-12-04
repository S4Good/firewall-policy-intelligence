"""Provisional Cisco IOS extended ACL export for the supported IPv4 policy model."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Any

SUPPORTED_PROTOCOLS = {"ip", "tcp", "udp", "icmp"}


def _wildcard(cidr: str) -> tuple[str, str]:
    import ipaddress

    network = ipaddress.ip_network(cidr, strict=True)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(f"Cisco IOS exporter supports IPv4 only: {cidr}")
    return str(network.network_address), str(network.hostmask)


def _address(cidr: str) -> str:
    address, wildcard = _wildcard(cidr)
    if wildcard == "0.0.0.0":
        return f"host {address}"
    if wildcard == "255.255.255.255":
        return "any"
    return f"{address} {wildcard}"


def render_acl(acl_name: str, rules: list[dict[str, Any]]) -> str:
    """Render supported ordered rules. Disabled and temporary rules are not accepted."""
    lines = [f"ip access-list extended {acl_name}"]
    for rule in sorted(rules, key=lambda item: int(item["sequence_number"])):
        if not rule["enabled"]:
            raise ValueError(f"Disabled rule cannot be rendered: {rule['rule_id']}")
        if rule["temporary"]:
            raise ValueError(f"Temporary rule expiry cannot be rendered: {rule['rule_id']}")

        protocol = str(rule["protocol"]).lower()
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {protocol}: {rule['rule_id']}")

        start = rule.get("destination_port_start")
        end = rule.get("destination_port_end")
        if protocol not in {"tcp", "udp"} and (start is not None or end is not None):
            raise ValueError(f"Ports are unsupported for {protocol}: {rule['rule_id']}")
        if (start is None) != (end is None):
            raise ValueError(f"Incomplete destination port range: {rule['rule_id']}")

        source = _address(str(rule["source_cidr"]))
        destination = _address(str(rule["destination_cidr"]))
        line = (
            f" {int(rule['sequence_number'])} {str(rule['action']).lower()} "
            f"{protocol} {source} {destination}"
        )
        if start is not None and end is not None and (int(start), int(end)) != (1, 65535):
            if int(start) == int(end):
                line += f" eq {int(start)}"
            else:
                line += f" range {int(start)} {int(end)}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def export_dataset(
    rules: list[dict[str, Any]],
    firewalls: list[dict[str, Any]],
    output_dir: Path,
    assessment_date: date,
    dataset_id: str,
) -> dict[str, Any]:
    """Write unverified ACL text and a manifest of omissions and export boundaries."""
    output_dir.mkdir(parents=True, exist_ok=True)
    firewall_ids = {str(firewall["firewall_id"]) for firewall in firewalls}
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    unsupported: list[dict[str, str]] = []

    for rule in rules:
        firewall_id = str(rule["firewall_id"])
        if firewall_id not in firewall_ids:
            raise ValueError(f"Rule references unknown firewall: {rule['rule_id']}")
        if not rule["enabled"]:
            unsupported.append(
                {"rule_id": str(rule["rule_id"]), "reason": "disabled_rule_not_exported"}
            )
        elif rule["temporary"]:
            unsupported.append(
                {
                    "rule_id": str(rule["rule_id"]),
                    "reason": "temporary_expiry_semantics_not_exported",
                }
            )
        else:
            direction = str(rule["direction"]).lower()
            if direction not in {"inbound", "outbound"}:
                unsupported.append(
                    {"rule_id": str(rule["rule_id"]), "reason": "unsupported_direction"}
                )
                continue
            grouped[(firewall_id, str(rule["acl_id"]), direction)].append(rule)

    exported_files: list[str] = []
    for firewall_id, acl_id, direction in sorted(grouped):
        name = f"{firewall_id}_{acl_id}_{direction.upper()}"
        text = render_acl(name, grouped[(firewall_id, acl_id, direction)])
        path = output_dir / f"{name}.cfg"
        path.write_text(
            "! UNVERIFIED: parse with Batfish before treating this configuration as validated.\n"
            "! ACLs have an implicit default deny; interface attachment is not emitted.\n"
            f"{text}",
            encoding="utf-8",
            newline="\n",
        )
        exported_files.append(path.name)

    manifest = {
        "dataset_id": dataset_id,
        "export_format": "cisco_ios_extended_acl",
        "assessment_date": assessment_date.isoformat(),
        "verification_status": "unverified",
        "verification_note": "No Batfish parse has been performed.",
        "default_action": "deny",
        "interface_attachment": "not_modelled_or_exported",
        "exported_files": exported_files,
        "unsupported_cases": unsupported,
    }
    (output_dir / "export_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest
