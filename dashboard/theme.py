"""Centralized minimalist dark theme for the FPI Streamlit dashboard."""

from __future__ import annotations

import streamlit as st

FONT_STACK = '"SF Mono", "SFMono-Regular", "Menlo", "Consolas", monospace'

PALETTE: dict[str, str] = {
    "bg": "#101113",
    "surface": "#18191C",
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
    --fpi-border: {PALETTE["border"]};
    --fpi-text: {PALETTE["text_primary"]};
    --fpi-text-muted: {PALETTE["text_secondary"]};
    --fpi-accent: {PALETTE["accent"]};
    --fpi-warning: {PALETTE["warning"]};
    --fpi-confirmed: {PALETTE["confirmed"]};
    --fpi-font: {FONT_STACK};
}}

html, body, [class*="css"], .stApp,
h1, h2, h3, h4, h5, h6, p, span, div, label, button, input, textarea, select,
[data-testid="stMetricValue"], [data-testid="stMetricLabel"],
[data-testid="stSidebar"], [data-testid="stDataFrame"], table, th, td, code, pre {{
    font-family: var(--fpi-font) !important;
}}

.stApp {{
    background-color: var(--fpi-bg);
    color: var(--fpi-text);
}}

/* Tight, balanced page container */
.block-container {{
    padding-top: 1.5rem;
    padding-bottom: 2rem;
    padding-left: 2rem;
    padding-right: 2rem;
    max-width: 1360px;
}}

/* Hide noisy Streamlit chrome */
#MainMenu, footer {{ visibility: hidden; }}
header[data-testid="stHeader"] {{
    background-color: var(--fpi-bg);
    border-bottom: 1px solid var(--fpi-border);
}}

/* Typography hierarchy */
h1 {{
    font-size: 1.25rem !important;
    font-weight: 600 !important;
    letter-spacing: -0.02em;
    color: var(--fpi-text) !important;
    margin: 0 0 0.25rem 0 !important;
}}
h2 {{
    font-size: 0.95rem !important;
    font-weight: 600 !important;
    letter-spacing: -0.01em;
    color: var(--fpi-text) !important;
    margin: 1rem 0 0.5rem 0 !important;
}}
h3 {{
    font-size: 0.85rem !important;
    font-weight: 600 !important;
    color: var(--fpi-text-muted) !important;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin: 0.75rem 0 0.4rem 0 !important;
}}

/* Sidebar */
section[data-testid="stSidebar"] {{
    background-color: var(--fpi-surface);
    border-right: 1px solid var(--fpi-border);
}}
section[data-testid="stSidebar"] .block-container {{
    padding-top: 1.25rem;
    padding-left: 1rem;
    padding-right: 1rem;
}}
.fpi-brand {{
    font-size: 0.9rem;
    font-weight: 600;
    color: var(--fpi-text);
    letter-spacing: 0.04em;
    padding-bottom: 0.75rem;
    margin-bottom: 0.75rem;
    border-bottom: 1px solid var(--fpi-border);
}}
.fpi-brand-sub {{
    display: block;
    font-size: 0.72rem;
    font-weight: 400;
    color: var(--fpi-text-muted);
    letter-spacing: 0.01em;
    margin-top: 0.2rem;
}}

/* Radio nav styling */
section[data-testid="stSidebar"] div[role="radiogroup"] {{
    gap: 0.2rem;
}}
section[data-testid="stSidebar"] div[role="radiogroup"] label {{
    padding: 0.4rem 0.6rem;
    border-radius: 6px;
    border: 1px solid transparent;
    color: var(--fpi-text-muted);
    font-size: 0.82rem;
}}
section[data-testid="stSidebar"] div[role="radiogroup"] label:hover {{
    background-color: #202226;
    color: var(--fpi-text);
}}
section[data-testid="stSidebar"] div[role="radiogroup"] label[data-checked="true"],
section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {{
    background-color: #202226;
    border-color: var(--fpi-border);
    color: var(--fpi-text);
}}

/* Native st.metric cards */
div[data-testid="stMetric"] {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 8px;
    padding: 0.85rem 1rem;
    box-shadow: none !important;
}}
div[data-testid="stMetricLabel"] p {{
    font-size: 0.72rem !important;
    color: var(--fpi-text-muted) !important;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}}
div[data-testid="stMetricValue"] {{
    font-size: 1.55rem !important;
    font-weight: 600 !important;
    color: var(--fpi-text) !important;
}}

/* Expanders */
details[data-testid="stExpander"] {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border) !important;
    border-radius: 7px !important;
    box-shadow: none !important;
}}
details[data-testid="stExpander"] summary {{
    font-size: 0.8rem !important;
    color: var(--fpi-text-muted) !important;
    padding: 0.55rem 0.85rem !important;
}}
details[data-testid="stExpander"] summary:hover {{
    color: var(--fpi-text) !important;
}}

/* Tabs */
button[data-baseweb="tab"] {{
    font-size: 0.8rem !important;
    color: var(--fpi-text-muted) !important;
    padding: 0.45rem 0.85rem !important;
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
    font-size: 0.8rem !important;
}}
.stButton > button {{
    background-color: var(--fpi-surface) !important;
    border: 1px solid var(--fpi-border) !important;
    border-radius: 6px !important;
    color: var(--fpi-text) !important;
    font-size: 0.78rem !important;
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
    padding-bottom: 0.85rem;
    margin-bottom: 1rem;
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
    gap: 0.4rem;
    padding: 0.25rem 0.6rem;
    border-radius: 6px;
    border: 1px solid var(--fpi-border);
    background-color: var(--fpi-surface);
    font-size: 0.73rem;
    color: var(--fpi-text-muted);
    line-height: 1.3;
}}
.fpi-pill-warn {{
    border-color: rgba(212, 165, 116, 0.35);
    color: var(--fpi-warning);
}}
.fpi-pill-ok {{
    border-color: rgba(77, 180, 154, 0.35);
    color: var(--fpi-accent);
}}
.fpi-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    display: inline-block;
    flex-shrink: 0;
}}
.fpi-dot-ok {{ background-color: var(--fpi-accent); }}
.fpi-dot-warn {{ background-color: var(--fpi-warning); }}
.fpi-dot-err {{ background-color: var(--fpi-confirmed); }}
.fpi-dot-muted {{ background-color: {PALETTE["muted"]}; }}

/* Compact engine status grid */
.fpi-engine-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 0.65rem;
    margin: 0.5rem 0 0.9rem 0;
}}
.fpi-engine-card {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 7px;
    padding: 0.7rem 0.85rem;
}}
.fpi-engine-head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 0.8rem;
    font-weight: 600;
    color: var(--fpi-text);
}}
.fpi-engine-meta {{
    margin-top: 0.25rem;
    font-size: 0.72rem;
    color: var(--fpi-text-muted);
}}

/* Key-value card for detail views */
.fpi-detail-box {{
    background-color: var(--fpi-surface);
    border: 1px solid var(--fpi-border);
    border-radius: 7px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.75rem;
    font-size: 0.78rem;
    line-height: 1.6;
}}
.fpi-kv-label {{
    color: var(--fpi-text-muted);
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
}}
.fpi-kv-val {{
    color: var(--fpi-text);
}}
.fpi-status-confirmed {{ color: var(--fpi-confirmed); font-weight: 600; }}
.fpi-status-candidate {{ color: var(--fpi-warning); font-weight: 600; }}
.fpi-status-unknown {{ color: var(--fpi-text-muted); font-weight: 600; }}
.fpi-status-exception {{ color: var(--fpi-accent); font-weight: 600; }}
</style>
"""


def inject_theme() -> None:
    """Inject the minimalist dark SF Mono stylesheet."""
    st.markdown(THEME_CSS, unsafe_allow_html=True)


def render_page_header(
    title: str,
    *,
    dataset_id: str,
    assessment_date: str,
    batfish_available: bool,
) -> None:
    """Render a compact page header with persistent Batfish and synthetic status indicators."""
    status_pill = (
        '<span class="fpi-pill fpi-pill-ok">'
        '<span class="fpi-dot fpi-dot-ok"></span>'
        "Saved run &middot; Batfish completed"
        "</span>"
        if batfish_available
        else '<span class="fpi-pill fpi-pill-warn">'
        '<span class="fpi-dot fpi-dot-warn"></span>'
        "Partial assessment &middot; Batfish unavailable in saved run"
        "</span>"
    )
    synthetic_pill = (
        '<span class="fpi-pill">'
        f"Synthetic demonstration &middot; Nexora GmbH (fictional) &middot; "
        f"{dataset_id} &middot; {assessment_date}"
        "</span>"
    )
    st.markdown(
        '<div class="fpi-topbar">'
        f"<h1>{title}</h1>"
        f'<div class="fpi-pills">{status_pill}{synthetic_pill}</div>'
        "</div>",
        unsafe_allow_html=True,
    )
    st.caption("Priorities describe synthetic scenarios, not findings about a real organization.")
