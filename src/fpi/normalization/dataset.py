"""Normalize validated CSV and Parquet values for assessment adapters."""

from __future__ import annotations

from datetime import date

import pandas as pd

from fpi.ingestion.dataset import DatasetBundle


def _boolean(series: pd.Series, field: str) -> pd.Series:
    values = series.astype(str).str.lower()
    invalid = ~values.isin({"true", "false"})
    if invalid.any():
        raise ValueError(f"{field} must contain only true/false values")
    return values.eq("true")


def normalize_dataset(bundle: DatasetBundle) -> DatasetBundle:
    rules = bundle.rules.copy()
    rules["enabled"] = _boolean(rules["enabled"], "rules.enabled")
    rules["temporary"] = _boolean(rules["temporary"], "rules.temporary")
    rules["sequence_number"] = pd.to_numeric(rules["sequence_number"], errors="raise").astype(
        "int64"
    )
    for field in ("destination_port_start", "destination_port_end"):
        rules[field] = pd.to_numeric(rules[field], errors="coerce").astype("Int64")
    for field in ("created_date", "last_review_date", "expiration_date"):
        rules[field] = pd.to_datetime(rules[field], errors="coerce").dt.date

    usage = bundle.usage.copy()
    usage["observation_date"] = pd.to_datetime(usage["observation_date"], errors="raise").dt.date
    usage["hits"] = pd.array(usage["hits"], dtype="Int64")

    events = bundle.events.copy()
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="raise", utc=True)
    events = events.sort_values(["case_id", "timestamp", "event_id"], kind="stable").reset_index(
        drop=True
    )
    manifest = dict(bundle.manifest)
    manifest["assessment_date"] = date.fromisoformat(str(manifest["assessment_date"])[:10])
    return DatasetBundle(
        directory=bundle.directory,
        firewalls=bundle.firewalls.copy(),
        rules=rules,
        zones=bundle.zones.copy(),
        topology=bundle.topology,
        assets=bundle.assets.copy(),
        applications=bundle.applications.copy(),
        policies=bundle.policies,
        usage=usage,
        events=events,
        manifest=manifest,
    )
