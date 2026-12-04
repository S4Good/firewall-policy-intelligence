"""Independent structural and referential-integrity checks for external data."""

from __future__ import annotations

import ipaddress

from fpi.ingestion.dataset import DatasetBundle


class SchemaValidationError(ValueError):
    """Raised when an external dataset violates the documented input contract."""


REQUIRED_FIELDS = {
    "firewalls": {"firewall_id"},
    "rules": {
        "rule_id",
        "firewall_id",
        "acl_id",
        "direction",
        "sequence_number",
        "source_cidr",
        "destination_cidr",
        "protocol",
        "destination_port_start",
        "destination_port_end",
        "action",
        "enabled",
        "application_id",
        "owner",
        "created_date",
        "last_review_date",
        "temporary",
        "expiration_date",
        "business_justification",
        "security_policy_id",
    },
    "zones": {"zone_id", "cidr"},
    "assets": {"asset_id", "zone_id", "cidr", "application_id"},
    "applications": {"application_id", "status"},
    "usage": {
        "record_id",
        "rule_id",
        "firewall_id",
        "observation_date",
        "hits",
        "telemetry_status",
    },
    "events": {
        "event_id",
        "case_id",
        "activity",
        "timestamp",
        "resource",
        "firewall_id",
        "rule_id",
    },
}


def _require_columns(name: str, actual: set[str], required: set[str]) -> None:
    missing = sorted(required - actual)
    if missing:
        raise SchemaValidationError(f"{name} is missing required columns: {missing}")


def _unique(values: list[str], entity: str, field: str) -> None:
    if not values or any(not value for value in values):
        raise SchemaValidationError(f"{entity}.{field} must contain non-empty values")
    if len(set(values)) != len(values):
        raise SchemaValidationError(f"{entity}.{field} must be unique")


def _cidr(value: str, entity: str, row_id: str) -> None:
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise SchemaValidationError(
            f"Invalid strict CIDR for {entity} {row_id}: {value}"
        ) from error
    if network.version != 4:
        raise SchemaValidationError(f"Only IPv4 is supported: {entity} {row_id}")


def validate_dataset(bundle: DatasetBundle) -> None:
    for name in ("firewalls", "rules", "zones", "assets", "applications", "usage", "events"):
        frame = getattr(bundle, name)
        _require_columns(name, set(frame.columns), REQUIRED_FIELDS[name])

    firewall_ids = bundle.firewalls["firewall_id"].astype(str).tolist()
    rule_ids = bundle.rules["rule_id"].astype(str).tolist()
    zone_ids = bundle.zones["zone_id"].astype(str).tolist()
    application_ids = bundle.applications["application_id"].astype(str).tolist()
    _unique(firewall_ids, "firewalls", "firewall_id")
    _unique(rule_ids, "rules", "rule_id")
    _unique(zone_ids, "zones", "zone_id")
    _unique(application_ids, "applications", "application_id")
    _unique(bundle.assets["asset_id"].astype(str).tolist(), "assets", "asset_id")
    _unique(bundle.usage["record_id"].astype(str).tolist(), "usage", "record_id")
    _unique(bundle.events["event_id"].astype(str).tolist(), "events", "event_id")

    firewall_set = set(firewall_ids)
    rule_set = set(rule_ids)
    zone_set = set(zone_ids)
    app_set = set(application_ids)
    policy_ids = {
        str(policy.get("policy_id", "")) for policy in bundle.policies.get("policies", [])
    }
    if any(not identifier for identifier in policy_ids):
        raise SchemaValidationError("Every security policy requires a policy_id")

    for row in bundle.rules.to_dict("records"):
        rule_id = str(row["rule_id"])
        if str(row["firewall_id"]) not in firewall_set:
            raise SchemaValidationError(f"Rule {rule_id} references unknown firewall")
        if str(row["application_id"]) not in app_set:
            raise SchemaValidationError(f"Rule {rule_id} references unknown application")
        policy_id = str(row["security_policy_id"])
        if policy_id and policy_id not in policy_ids:
            raise SchemaValidationError(f"Rule {rule_id} references unknown security policy")
        _cidr(str(row["source_cidr"]), "rule source", rule_id)
        _cidr(str(row["destination_cidr"]), "rule destination", rule_id)
        if str(row["direction"]) not in {"inbound", "outbound"}:
            raise SchemaValidationError(f"Rule {rule_id} has unsupported direction")
        if str(row["action"]).lower() not in {"permit", "deny"}:
            raise SchemaValidationError(f"Rule {rule_id} has unsupported action")
        if str(row["protocol"]).lower() not in {"ip", "tcp", "udp", "icmp"}:
            raise SchemaValidationError(f"Rule {rule_id} has unsupported protocol")
        start, end = row["destination_port_start"], row["destination_port_end"]
        if (start is None or start == "") != (end is None or end == ""):
            raise SchemaValidationError(f"Rule {rule_id} has an incomplete port range")
        if start is not None and start != "":
            try:
                first, last = int(start), int(end)
            except (TypeError, ValueError) as error:
                raise SchemaValidationError(f"Rule {rule_id} has non-integer ports") from error
            if not (1 <= first <= last <= 65535):
                raise SchemaValidationError(f"Rule {rule_id} has an invalid port range")
            if str(row["protocol"]).lower() not in {"tcp", "udp"}:
                raise SchemaValidationError(f"Rule {rule_id} specifies ports on non-TCP/UDP")
        try:
            int(row["sequence_number"])
        except (TypeError, ValueError) as error:
            raise SchemaValidationError(f"Rule {rule_id} has invalid sequence_number") from error

    for row in bundle.zones.to_dict("records"):
        _cidr(str(row["cidr"]), "zone", str(row["zone_id"]))
    for row in bundle.assets.to_dict("records"):
        if str(row["zone_id"]) not in zone_set:
            raise SchemaValidationError(f"Asset {row['asset_id']} references unknown zone")
        if str(row["application_id"]) not in app_set:
            raise SchemaValidationError(f"Asset {row['asset_id']} references unknown application")
        _cidr(str(row["cidr"]), "asset", str(row["asset_id"]))
    for frame_name in ("usage", "events"):
        frame = getattr(bundle, frame_name)
        if not set(frame["firewall_id"].astype(str)) <= firewall_set:
            raise SchemaValidationError(f"{frame_name} references unknown firewall")
        if not set(frame["rule_id"].astype(str)) <= rule_set:
            raise SchemaValidationError(f"{frame_name} references unknown rule")
    if bundle.usage["telemetry_status"].isin(["complete", "missing"]).eq(False).any():
        raise SchemaValidationError("Usage telemetry_status must be complete or missing")
    missing_rows = bundle.usage["telemetry_status"].eq("missing")
    if bundle.usage.loc[missing_rows, "hits"].notna().any():
        raise SchemaValidationError("Missing usage telemetry must not have a hits value")
    complete_rows = bundle.usage["telemetry_status"].eq("complete")
    if bundle.usage.loc[complete_rows, "hits"].isna().any():
        raise SchemaValidationError("Complete usage telemetry requires a hits value")

    try:
        assessment_date = str(bundle.manifest["assessment_date"])
        assessment_date = assessment_date[:10]
        import datetime

        datetime.date.fromisoformat(assessment_date)
    except (KeyError, TypeError, ValueError) as error:
        raise SchemaValidationError("Manifest must contain an ISO assessment_date") from error

    nodes = {str(node.get("node_id", "")) for node in bundle.topology.get("nodes", [])}
    expected_nodes = firewall_set | zone_set
    if not expected_nodes <= nodes:
        raise SchemaValidationError("Topology must include every firewall and network zone")
    if not all(
        str(link.get(key, "")) in nodes
        for link in bundle.topology.get("links", [])
        for key in ("source_id", "target_id")
    ):
        raise SchemaValidationError("Topology links must reference declared nodes")
