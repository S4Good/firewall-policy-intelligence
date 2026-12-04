"""Plotly visualization of normalized finding counts."""

from __future__ import annotations

from collections import Counter
from typing import Any

import plotly.graph_objects as go


def findings_figure(findings: list[dict[str, Any]]) -> go.Figure:
    counts = Counter((str(finding["category_id"]), str(finding["status"])) for finding in findings)
    categories = sorted({category for category, _ in counts})
    statuses = sorted({status for _, status in counts})
    figure = go.Figure()
    for status in statuses:
        figure.add_bar(
            name=status,
            x=categories,
            y=[counts[(category, status)] for category in categories],
        )
    figure.update_layout(
        barmode="stack",
        title="Assessment findings by category and status",
        xaxis_title="Category",
        yaxis_title="Finding count",
    )
    return figure
