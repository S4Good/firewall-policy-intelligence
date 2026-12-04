"""Load operational dataset files only; expected findings are never ingested here."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd


@dataclass(frozen=True)
class DatasetBundle:
    directory: Path
    firewalls: pd.DataFrame
    rules: pd.DataFrame
    zones: pd.DataFrame
    topology: dict[str, Any]
    assets: pd.DataFrame
    applications: pd.DataFrame
    policies: dict[str, Any]
    usage: pd.DataFrame
    events: pd.DataFrame
    manifest: dict[str, Any]


def load_dataset(directory: Path | str) -> DatasetBundle:
    """Read one operational dataset directory, deliberately excluding ground truth."""
    root = Path(directory).expanduser().resolve()
    files = {
        "firewalls": "firewalls.csv",
        "rules": "firewall_rules.csv",
        "zones": "network_zones.csv",
        "topology": "network_topology.json",
        "assets": "assets.csv",
        "applications": "applications.csv",
        "policies": "security_policies.json",
        "usage": "rule_usage.parquet",
        "events": "change_event_log.parquet",
        "manifest": "dataset_manifest.json",
    }
    missing = [filename for filename in files.values() if not (root / filename).is_file()]
    if missing:
        raise FileNotFoundError(
            f"Dataset directory {root} is missing required operational files: {missing}"
        )
    return DatasetBundle(
        directory=root,
        firewalls=pd.read_csv(root / files["firewalls"], keep_default_na=False),
        rules=pd.read_csv(root / files["rules"], keep_default_na=False),
        zones=pd.read_csv(root / files["zones"], keep_default_na=False),
        topology=json.loads((root / files["topology"]).read_text(encoding="utf-8")),
        assets=pd.read_csv(root / files["assets"], keep_default_na=False),
        applications=pd.read_csv(root / files["applications"], keep_default_na=False),
        policies=json.loads((root / files["policies"]).read_text(encoding="utf-8")),
        usage=pd.read_parquet(root / files["usage"]),
        events=pd.read_parquet(root / files["events"]),
        manifest=json.loads((root / files["manifest"]).read_text(encoding="utf-8")),
    )
