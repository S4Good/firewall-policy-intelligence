"""Centralized minimalist dark theme and provenance header for the FPI dashboard."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

from fpi.reporting.provenance import resolve_execution_provenance

UI_FONT_STACK = (
    '-apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Arial, sans-serif'
)
MONO_FONT_STACK = '"SF Mono", "SFMono-Regular", "Menlo", "Consolas", monospace'
FONT_STACK = MONO_FONT_STACK

PALETTE: dict[str, str] = {
    "bg": "#101113",
    "surface": "#18191C",
    "surface_alt": "#1F2126",
    "border": "#292B30",
    "text_primary": "#F4F4F5",
    "text_secondary": "#A1A1AA",
    "accent": "#4DB49A",
    "warning": "#D4A574",
    "confirmed": "#E16B6B",
    "muted": "#71717A",
}

THEME_CSS = f"""
<style>
:root {{
    --fpi-bg: {PALETTE["bg"]};
    --fpi-surface: {PALETTE["surface"]};
    --fpi-surface-alt: {PALETTE["surface_alt"]};
    --fpi-border: {PALETTE["border"]};
    --fpi-text: {PALETTE["text_primary"]};
    --fpi-text-muted: {PALETTE["text_secondary"]};
    --fpi-accent: {PALETTE["accent"]};
    --fpi-warning: {PALETTE["warning"]};
    --fpi-confirmed: {PALETTE["confirmed"]};
    --fpi-sans: {UI_FONT_STACK};
    --fpi-mono: {MONO_FONT_STACK};
}}

/* Apply readable UI font to document root without overriding icon spans */
html, body, .stApp {{
    font-family: var(--fpi-sans);
    background-color: var(--fpi-bg);
    color: var(--fpi-text);
    font-size: 14px;
}}

/* Reserve monospace strictly for technical code, identifiers, and numeric metrics */
code, pre, .fpi-mono,
[data-testid="stMetricValue"],
[data-testid="stCode"] pre,
[data-testid="stCode"] code {{
    font-family: var(--fpi-mono);
}}

/* Wide, well-proportioned desktop container */
.block-container {{
    padding-top: 1.4rem;
    padding-bottom: 2.5rem;
    padding-left: 2.2rem;
    padding-right: 2.2rem;
    max-width: 1560px;
}}

/* Restrained Streamlit header */
#MainMenu, footer {{ visibility: hidden; }}
header[data-testid="stHeader"] {{
    background-color: var(--fpi-bg);
    border-bottom: 1px solid var(--fpi-border);
}}

/* Typography hierarchy */
h1 {{
    font-family: var(--fpi-sans);
    font-size: 1.55rem !important;
    font-weight: 600 !important;
    letter-spacing: -0.02em;
    color: var(--fpi-text) !important;
    margin: 0 0 0.25rem 0 !important;
}}
h2 {{
    font-family: var(--fpi-sans);
    font-size: 1.12rem !important;
    font-weight: 600 !important;
    letter-spacing: -0.01em;
    color: var(--fpi-text) !important;
    margin: 1.15rem 0 0.55rem 0 !important;
}}
h3 {{
    font-family: var(--fpi-sans);
    font-size: 0.9rem !important;
    font-weight: 600 !important;
    color: var(--fpi-text-muted) !important;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin: 0.85rem 0 0.45rem 0 !important;
}}

/* Sidebar — clean width, zero horizontal scrolling */
section[data-testid="stSidebar"] {{
    background-color: var(--fpi-surface);
    border-right: 1px solid var(--fpi-border);
    min-width: 240px;
    max-width: 270px;
}}
section[data-testid="stSidebar"] > div:first-child {{
    overflow-x: hidden;
}}
section[data-testid="stSidebar"] .block-container {{
    padding-top: 1.15rem;
    padding-left: 0.95rem;
    padding-right: 0.95rem;
    overflow-x: hidden;
}}
section[data-testid="stSidebar"] * {{
    box-sizing: border-box;
    max-width: 100%;
}}
.fpi-brand {{
    font-size: 1.0rem;
    font-weight: 600;
    color: var(--fpi-text);
    letter-spacing: 0.02em;
    padding-bottom: 0.75rem;
    margin-bottom: 0.75rem;
    border-bottom: 1px solid var(--fpi-border);
}}
.fpi-brand-sub {{
    display: block;
    font-size: 0.78rem;
    font-weight: 400;
    color: var(--fpi-text-muted);
    letter-spacing: 0.01em;
    margin-top: 0.2rem;
}}

/* Radio navigation items */
section[data-testid="stSidebar"] div[role="radiogroup"] {{
    gap: 0.25rem;
}}
section[data-testid="stSidebar"] div[role="radiogroup"] label {{
    padding: 0.45rem 0.65rem;
    border-radius: 6px;
    border: 1px solid transparent;
    color: var(--fpi-text-muted);
    font-size: 0.88rem;
    width: 100%;
}}
section[data-testid="stSidebar"] div[role="radiogroup"] label:hover {{
    background-color: var(--fpi-surface-alt);
    color: var(--fpi-text);
}}
section[data-testid="stSidebar"] div[role="radiogroup"] label[data-checked="true"],
section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {{
    background-color: var(--fpi-surface-alt);
    border-color: var(--fpi-border);
    color: var(--fpi-text);
}}

/* Native st.metric cards */
div[data-testid="stMetric"] {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 8px;
    padding: 0.9rem 1.05rem;
    box-shadow: none !important;
}}
div[data-testid="stMetricLabel"] p {{
    font-size: 0.78rem !important;
    color: var(--fpi-text-muted) !important;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    line-height: 1.3;
}}
div[data-testid="stMetricValue"] {{
    font-size: 1.65rem !important;
    font-weight: 600 !important;
    color: var(--fpi-text) !important;
    line-height: 1.25;
}}

/* Expanders — preserve native icon alignment */
details[data-testid="stExpander"] {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border) !important;
    border-radius: 7px !important;
    box-shadow: none !important;
}}
details[data-testid="stExpander"] summary {{
    font-size: 0.88rem !important;
    color: var(--fpi-text) !important;
    padding: 0.6rem 0.9rem !important;
}}
details[data-testid="stExpander"] summary:hover {{
    color: var(--fpi-accent) !important;
}}

/* Tabs */
button[data-baseweb="tab"] {{
    font-size: 0.88rem !important;
    color: var(--fpi-text-muted) !important;
    padding: 0.5rem 0.95rem !important;
}}
button[data-baseweb="tab"][aria-selected="true"] {{
    color: var(--fpi-text) !important;
}}

/* Inputs & buttons */
.stTextInput input, .stSelectbox div[data-baseweb="select"],
.stMultiSelect div[data-baseweb="select"] {{
    background-color: var(--fpi-surface) !important;
    border-color: var(--fpi-border) !important;
    border-radius: 6px !important;
    font-size: 0.86rem !important;
}}
.stButton > button {{
    background-color: var(--fpi-surface) !important;
    border: 1px solid var(--fpi-border) !important;
    border-radius: 6px !important;
    color: var(--fpi-text) !important;
    font-size: 0.84rem !important;
    box-shadow: none !important;
}}
.stButton > button:hover {{
    border-color: var(--fpi-accent) !important;
    color: var(--fpi-accent) !important;
}}

/* Persistent top status header bar */
.fpi-topbar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    padding-bottom: 0.75rem;
    margin-bottom: 0.5rem;
    border-bottom: 1px solid var(--fpi-border);
}}
.fpi-pills {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
}}
.fpi-pill {{
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    padding: 0.3rem 0.7rem;
    border-radius: 6px;
    border: 1px solid var(--fpi-border);
    background-color: var(--fpi-surface);
    font-size: 0.8rem;
    color: var(--fpi-text-muted);
    line-height: 1.35;
}}
.fpi-pill-warn {{
    border-color: rgba(212, 165, 116, 0.45);
    color: var(--fpi-warning);
}}
.fpi-pill-ok {{
    border-color: rgba(77, 180, 154, 0.45);
    color: var(--fpi-accent);
}}
.fpi-pill-err {{
    border-color: rgba(225, 107, 107, 0.45);
    color: var(--fpi-confirmed);
}}
.fpi-dot {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    display: inline-block;
    flex-shrink: 0;
}}
.fpi-dot-ok {{ background-color: var(--fpi-accent); }}
.fpi-dot-warn {{ background-color: var(--fpi-warning); }}
.fpi-dot-err {{ background-color: var(--fpi-confirmed); }}
.fpi-dot-muted {{ background-color: {PALETTE["muted"]}; }}

/* Provenance strip under topbar */
.fpi-provenance-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem 1.25rem;
    font-size: 0.8rem;
    color: var(--fpi-text-muted);
    margin-bottom: 0.9rem;
    line-height: 1.45;
}}
.fpi-provenance-item strong {{
    color: var(--fpi-text);
    font-weight: 500;
}}
.fpi-provenance-warn {{
    color: var(--fpi-warning);
}}

/* Management summary & callout cards */
.fpi-summary-card {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-left: 3px solid var(--fpi-accent);
    border-radius: 7px;
    padding: 0.95rem 1.15rem;
    margin: 0.4rem 0 1.0rem 0;
    font-size: 0.9rem;
    line-height: 1.6;
    color: var(--fpi-text);
}}
.fpi-summary-card-warn {{
    border-left-color: var(--fpi-warning);
}}
.fpi-summary-card-err {{
    border-left-color: var(--fpi-confirmed);
}}
.fpi-summary-title {{
    font-size: 0.8rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--fpi-text-muted);
    margin-bottom: 0.35rem;
}}

/* Compact category coverage indicator grid */
.fpi-cov-panel {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 8px;
    padding: 0.9rem 1.05rem;
    height: 100%;
}}
.fpi-cov-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 0.65rem;
}}
.fpi-cov-title {{
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--fpi-text);
}}
.fpi-cov-badge {{
    font-family: var(--fpi-mono);
    font-size: 0.78rem;
    color: var(--fpi-accent);
}}
.fpi-cov-grid {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.4rem;
}}
.fpi-cov-chip {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.45rem;
    padding: 0.38rem 0.55rem;
    border-radius: 6px;
    border: 1px solid var(--fpi-border);
    background-color: var(--fpi-bg);
    font-size: 0.78rem;
    line-height: 1.25;
}}
.fpi-cov-left {{
    display: flex;
    align-items: center;
    gap: 0.4rem;
    min-width: 0;
    overflow: hidden;
}}
.fpi-cov-id {{
    font-family: var(--fpi-mono);
    font-weight: 600;
    color: var(--fpi-text);
    flex-shrink: 0;
}}
.fpi-cov-name {{
    color: var(--fpi-text-muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}}
.fpi-cov-count {{
    font-family: var(--fpi-mono);
    font-size: 0.75rem;
    color: var(--fpi-text-muted);
    flex-shrink: 0;
}}

/* Compact engine status grid */
.fpi-engine-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 0.65rem;
    margin: 0.75rem 0 0.95rem 0;
}}
.fpi-engine-card {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 7px;
    padding: 0.75rem 0.9rem;
}}
.fpi-engine-head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 0.86rem;
    font-weight: 600;
    color: var(--fpi-text);
}}
.fpi-engine-meta {{
    margin-top: 0.25rem;
    font-family: var(--fpi-mono);
    font-size: 0.76rem;
    color: var(--fpi-text-muted);
}}

/* Key-value card for detail views */
.fpi-detail-box {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 7px;
    padding: 0.95rem 1.1rem;
    margin-bottom: 0.75rem;
    font-size: 0.88rem;
    line-height: 1.6;
}}
.fpi-kv-label {{
    color: var(--fpi-text-muted);
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 0.3rem;
}}
.fpi-kv-row {{
    margin-bottom: 0.2rem;
}}
.fpi-badge {{
    display: inline-block;
    padding: 0.14rem 0.5rem;
    border-radius: 5px;
    font-family: var(--fpi-mono);
    font-size: 0.76rem;
    font-weight: 600;
    border: 1px solid var(--fpi-border);
    background-color: var(--fpi-bg);
}}
.fpi-status-confirmed {{ color: var(--fpi-confirmed); font-weight: 600; }}
.fpi-status-candidate {{ color: var(--fpi-warning); font-weight: 600; }}
.fpi-status-unknown {{ color: var(--fpi-text-muted); font-weight: 600; }}
.fpi-status-exception {{ color: var(--fpi-accent); font-weight: 600; }}
.fpi-status-clear {{ color: var(--fpi-text-muted); }}
</style>
"""


def inject_theme() -> None:
    """Inject the minimalist dark stylesheet while preserving native Streamlit icons."""
    st.markdown(THEME_CSS, unsafe_allow_html=True)


def render_page_header(
    title: str,
    *,
    dataset_id: str,
    assessment_date: str,
    batfish_available: bool,
    report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Render page header with explicit stored-report provenance and synthetic disclosure."""
    source_report = report if report is not None else {
        "assessment_date": assessment_date,
        "batfish": {
            "status": "available" if batfish_available else "unavailable",
            "analysis_status": "parsed" if batfish_available else "not_run",
        },
    }
    provenance = resolve_execution_provenance(source_report)
    bf_ok = provenance["batfish_ok"]

    if bf_ok and provenance["is_fresh"]:
        status_pill = (
            '<span class="fpi-pill fpi-pill-ok">'
            '<span class="fpi-dot fpi-dot-ok"></span>'
            f'Stored report &middot; {html.escape(provenance["batfish_label"])}'
            "</span>"
        )
    elif bf_ok and provenance["is_offline_refresh"]:
        status_pill = (
            '<span class="fpi-pill fpi-pill-warn">'
            '<span class="fpi-dot fpi-dot-warn"></span>'
            "Stored report &middot; Offline refresh (saved Batfish run)"
            "</span>"
        )
    elif bf_ok:
        status_pill = (
            '<span class="fpi-pill fpi-pill-warn">'
            '<span class="fpi-dot fpi-dot-warn"></span>'
            "Stored report &middot; Batfish recorded (provenance unspecified)"
            "</span>"
        )
    else:
        status_pill = (
            '<span class="fpi-pill fpi-pill-warn">'
            '<span class="fpi-dot fpi-dot-warn"></span>'
            "Partial assessment &middot; Batfish unavailable"
            "</span>"
        )

    synthetic_pill = (
        '<span class="fpi-pill">'
        f"Synthetic &middot; Nexora GmbH (fictional) &middot; "
        f'<span class="fpi-mono">{html.escape(dataset_id)}</span>'
        "</span>"
    )

    st.markdown(
        '<div class="fpi-topbar">'
        f"<h1>{html.escape(title)}</h1>"
        f'<div class="fpi-pills">{status_pill}{synthetic_pill}</div>'
        "</div>",
        unsafe_allow_html=True,
    )

    disclaimer_html = (
        f'<span class="fpi-provenance-item fpi-provenance-warn">'
        f'{html.escape(provenance["disclaimer"])}</span>'
        if provenance["disclaimer"]
        else ""
    )
    st.markdown(
        '<div class="fpi-provenance-bar">'
        f'<span class="fpi-provenance-item"><strong>Source:</strong> '
        f'Viewing stored assessment ({html.escape(provenance["mode_label"])})</span>'
        f'<span class="fpi-provenance-item"><strong>Dataset date:</strong> '
        f'<span class="fpi-mono">{html.escape(provenance["dataset_assessment_date"])}</span></span>'
        f'<span class="fpi-provenance-item"><strong>Executed:</strong> '
        f'<span class="fpi-mono">{html.escape(provenance["executed_at_display"])}</span></span>'
        f'<span class="fpi-provenance-item"><strong>Generated:</strong> '
        f'<span class="fpi-mono">{html.escape(provenance["report_generated_at"])}</span></span>'
        f"{disclaimer_html}"
        "</div>",
        unsafe_allow_html=True,
    )
    st.caption(
        "Viewing stored assessment results — opening this dashboard does not execute engines. "
        "Priorities describe synthetic scenarios, not findings about a real organization."
    )
    return provenance
