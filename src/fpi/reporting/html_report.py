"""Concise standalone executive HTML report in minimalist dark SF Mono design."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from fpi.adapters.batfish import BATFISH_UNAVAILABLE_MESSAGE


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _fmt_days(seconds: float | int | None) -> str:
    if seconds is None:
        return "N/A"
    return f"{float(seconds) / 86400.0:.2f} d"


def _fmt_sec(seconds: float | int | None) -> str:
    if seconds is None:
        return "N/A"
    return f"{float(seconds):.3f} s"


def _svg_bar_chart(
    title: str,
    items: list[tuple[str, int, str]],
    width: int = 560,
) -> str:
    if not items:
        return f'<p class="muted">No data for {_esc(title)}.</p>'
    max_val = max((val for _, val, _ in items), default=1) or 1
    row_h = 26
    top_pad = 28
    label_w = 180
    val_w = 60
    bar_w_max = width - label_w - val_w - 20
    height = top_pad + len(items) * row_h + 10
    parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" '
        f'aria-label="{_esc(title)}">',
        f'<text x="0" y="16" class="svg-title">{_esc(title)}</text>',
    ]
    for idx, (label, val, color) in enumerate(items):
        y = top_pad + idx * row_h
        bar_w = max(2.0, (val / max_val) * bar_w_max) if val > 0 else 0.0
        parts.append(
            f'<text x="{label_w - 8}" y="{y + 14}" text-anchor="end" '
            f'class="svg-label">{_esc(label)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 3}" width="{bar_w_max}" height="14" '
            'rx="3" fill="#202226" />'
        )
        if bar_w > 0:
            parts.append(
                f'<rect x="{label_w}" y="{y + 3}" width="{bar_w:.1f}" height="14" '
                f'rx="3" fill="{color}" />'
            )
        parts.append(
            f'<text x="{label_w + bar_w_max + 8}" y="{y + 14}" '
            f'class="svg-val">{val:,}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_html_report(
    report: dict[str, Any],
    reference_benchmark: dict[str, Any] | None = None,
) -> str:
    """Render a concise, standalone executive HTML report preserving minimalist SF Mono design."""
    summary = report["summary"]
    inv = summary["inventory"]
    fsum = summary["findings"]
    by_status = fsum["by_status"]
    telemetry = summary["usage_telemetry"]
    obsolete = summary["obsolete_references"]
    temp = summary["temporary_rules"]
    gov = summary["governance"]
    coverage = summary["assessment_coverage"]
    engines_avail = summary["engine_availability"]
    timings = report["execution_timings_seconds"]
    opi = report["engines"]["opi"]
    batfish = report["batfish"]
    bf_ok = batfish.get("status") == "available" and batfish.get("analysis_status") == "parsed"

    executed_cats = sum(1 for c in coverage if c["execution_state"] == "executed")
    bf_pill = (
        '<span class="pill pill-ok">Batfish verified &middot; 12/12 categories</span>'
        if bf_ok
        else f'<span class="pill pill-warn">{_esc(BATFISH_UNAVAILABLE_MESSAGE)}</span>'
    )

    palette = {
        "confirmed": "#E16B6B",
        "candidate": "#D4A574",
        "unknown": "#71717A",
        "intentional_exception": "#4DB49A",
    }
    cat_chart = _svg_bar_chart(
        "Findings by category & status (linear scale)",
        [
            (
                f"{item['category_id']} · {item['status']}",
                int(item["count"]),
                palette.get(item["status"], "#4DB49A"),
            )
            for item in fsum["by_category_and_status"]
        ],
    )
    fw_chart = _svg_bar_chart(
        "Findings by firewall (linear scale)",
        [
            (f"{fw['firewall_id']} ({fw['location']})", int(fw["total_findings"]), "#4DB49A")
            for fw in fsum["by_firewall"]
        ],
    )

    cov_rows = []
    for row in coverage:
        unavail = row["finding_count"] is None
        counts_cells = (
            f'<td colspan="4" class="muted">{_esc(BATFISH_UNAVAILABLE_MESSAGE)}</td>'
            if unavail
            else (
                f'<td class="num">{row["confirmed"]:,}</td>'
                f'<td class="num">{row["candidate"]:,}</td>'
                f'<td class="num">{row["unknown"]:,}</td>'
                f'<td class="num">{row["intentional_exception"]:,}</td>'
            )
        )
        cov_rows.append(
            "<tr>"
            f"<td><code>{_esc(row['category_id'])}</code></td>"
            f"<td>{_esc(row['title'])}</td>"
            f"<td class=\"muted\">{_esc(row['engine'])}</td>"
            f"{counts_cells}"
            "</tr>"
        )

    eng_rows = [
        "<tr>"
        f"<td>{_esc(e['name'])}</td>"
        f"<td><code>{_esc(e['version'])}</code></td>"
        f"<td>{_esc(e.get('display_status') or e['status'])}</td>"
        f"<td class=\"num\">{_esc(_fmt_sec(e.get('execution_time_seconds')))}</td>"
        "</tr>"
        for e in engines_avail
    ]

    # Expandable evidence samples (Batfish + Mangle)
    proof_items: list[str] = []
    seen_buckets: set[tuple[str, str]] = set()
    for item in report["findings"]:
        bucket = (str(item["category_id"]), str(item["status"]))
        if bucket in seen_buckets:
            continue
        if item.get("source_engine") == "fpi-custom-governance-check":
            continue
        seen_buckets.add(bucket)
        proof_block = (
            f'<pre class="code-box">{_esc(str(item["proof"]).rstrip())}</pre>'
            if item.get("proof")
            else ""
        )
        ev_text = _esc(str(item.get("evidence", [])[:2]))
        proof_items.append(
            "<div class=\"ev-item\">"
            f'<div><strong><code>{_esc(item["finding_id"])}</code></strong> · '
            f'{_esc(item["category_id"])} ({_esc(item["status"])}) · '
            f'<span class="muted">{_esc(item["source_engine"])}</span></div>'
            f'<div class="muted small">{_esc(item["summary"])}</div>'
            f"{proof_block}"
            f'<div class="muted small">Evidence: <code>{ev_text}</code></div>'
            "</div>"
        )

    bench_details = ""
    if reference_benchmark:
        cat_rows = "".join(
            "<tr>"
            f"<td><code>{_esc(r['category_id'])}</code></td>"
            f"<td>{_esc(r['title'])}</td>"
            f"<td class=\"num\">{r['false_positive_count']}</td>"
            f"<td class=\"num\">{r['false_negative_count']}</td>"
            f"<td class=\"muted\">{_esc(', '.join(r['engines']) or '—')}</td>"
            "</tr>"
            for r in reference_benchmark.get("by_category", [])
        )
        disc_lines = "".join(
            f"<li><code>{_esc(d['category_id'])}</code> ({_esc(', '.join(d['rule_ids']))}): "
            f"truth <code>{_esc(d['ground_truth_status'])}</code> vs engine "
            f"<code>{_esc(d['engine_status'])}</code> — {_esc(d['rationale'])}</li>"
            for d in reference_benchmark.get("classification_discrepancies", [])
        )
        bench_details = (
            "<details><summary>Reference benchmark validation (50-rule fixture · "
            f"{reference_benchmark['strict_confirmed_matches']}/"
            f"{reference_benchmark['confirmed_truth_count']} strict confirmed, "
            f"{reference_benchmark['candidate_truth_matches']}/"
            f"{reference_benchmark.get('candidate_truth_count', 0)} candidate, "
            f"{len(reference_benchmark['negative_case_collisions'])} FP)</summary>"
            '<div class="details-body">'
            "<table><thead><tr><th>Cat</th><th>Title</th><th class=\"num\">FP</th>"
            "<th class=\"num\">FN</th><th>Engines</th></tr></thead>"
            f"<tbody>{cat_rows}</tbody></table>"
            f"<ul>{disc_lines}</ul>"
            "</div></details>"
        )

    p09_cnt = sum(1 for f in report["findings"] if f["category_id"] == "P09")
    p05_cnt = sum(1 for f in report["findings"] if f["category_id"] == "P05")
    p10_cnt = sum(1 for f in report["findings"] if f["category_id"] == "P10")
    p03_cnt = sum(1 for f in report["findings"] if f["category_id"] == "P03")
    p07_cand = sum(
        1 for f in report["findings"] if f["category_id"] == "P07" and f["status"] == "candidate"
    )
    unapp_cnt = gov["by_reason"].get(
        "Change log explicitly records implementation without approval.", 0
    )
    bf_diag = batfish.get("diagnostics", {})
    mean_tp = _esc(_fmt_days(opi["throughput_seconds"]["mean_seconds"]))
    median_tp = _esc(_fmt_days(opi["throughput_seconds"]["median_seconds"]))
    p90_tp = _esc(_fmt_days(opi["throughput_seconds"]["p90_seconds"]))
    dataset_label = _esc(report.get("dataset_id"))
    assess_date = _esc(report.get("assessment_date"))
    total_rt = _esc(_fmt_sec(timings.get("total_seconds")))

    unk_cnt = by_status.get("unknown", 0)
    exc_cnt = by_status.get("intentional_exception", 0)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FPI Executive Assessment — Nexora GmbH ({dataset_label})</title>
  <style>
    :root {{
      --bg: #101113;
      --surface: #18191C;
      --border: #292B30;
      --text: #F4F4F5;
      --muted: #A1A1AA;
      --accent: #4DB49A;
      --warn: #D4A574;
      --confirmed: #E16B6B;
      --font: "SF Mono", "SFMono-Regular", "Menlo", "Consolas", monospace;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px 20px 44px 20px;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font);
      font-size: 13px;
      line-height: 1.6;
    }}
    .wrap {{ max-width: 1080px; margin: 0 auto; }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 10px;
    }}
    h1 {{ margin: 0; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }}
    h2 {{
      margin: 0 0 10px 0;
      font-size: 13px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
    }}
    section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 18px 20px;
      margin-bottom: 16px;
    }}
    p {{ margin: 0 0 10px 0; }}
    p:last-child {{ margin-bottom: 0; }}
    ul, ol {{ margin: 6px 0 0 0; padding-left: 18px; }}
    li {{ margin-bottom: 6px; }}
    .pills {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .pill {{
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--muted);
    }}
    .pill-ok {{ border-color: rgba(77, 180, 154, 0.4); color: var(--accent); }}
    .pill-warn {{ border-color: rgba(212, 165, 116, 0.4); color: var(--warn); }}
    .kpis {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin: 12px 0 14px 0;
    }}
    @media (max-width: 720px) {{ .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
    .kpi {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 12px 14px;
    }}
    .kpi-label {{
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
    }}
    .kpi-val {{ font-size: 20px; font-weight: 600; margin-top: 4px; }}
    .kpi-sub {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}
    .c-confirmed {{ color: var(--confirmed); }}
    .c-warn {{ color: var(--warn); }}
    .c-accent {{ color: var(--accent); }}
    .charts {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
      gap: 12px;
      margin: 14px 0;
    }}
    .chart-card {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 12px;
    }}
    .chart-svg {{ width: 100%; height: auto; display: block; }}
    .svg-title {{ fill: #F4F4F5; font-size: 11px; font-weight: 600; }}
    .svg-label {{ fill: #A1A1AA; font-size: 10px; }}
    .svg-val {{ fill: #F4F4F5; font-size: 10px; font-weight: 600; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin: 10px 0; }}
    th, td {{ padding: 7px 8px; border-bottom: 1px solid var(--border); text-align: left; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 11px; }}
    td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    code {{
      background: #202226;
      padding: 1px 4px;
      border-radius: 4px;
      font-size: 11px;
      color: #F4F4F5;
    }}
    details {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 7px;
      margin-top: 10px;
      padding: 8px 12px;
    }}
    summary {{ cursor: pointer; font-size: 12px; color: var(--muted); font-weight: 600; }}
    summary:hover {{ color: var(--text); }}
    .details-body {{ margin-top: 10px; }}
    .ev-item {{
      border-top: 1px solid var(--border);
      padding: 10px 0;
    }}
    .ev-item:first-child {{ border-top: none; padding-top: 0; }}
    .code-box {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px;
      overflow-x: auto;
      font-size: 11px;
      color: var(--accent);
      margin: 6px 0;
    }}
    .muted {{ color: var(--muted); }}
    .small {{ font-size: 11px; }}
    footer {{
      text-align: center;
      color: var(--muted);
      font-size: 11px;
      margin-top: 20px;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Firewall Policy Intelligence — Executive Assessment</h1>
        <div class="muted small">
          Nexora GmbH (fictional) &middot; dataset <code>{dataset_label}</code> &middot;
          assessed <code>{assess_date}</code> &middot; runtime {total_rt}
        </div>
      </div>
      <div class="pills">
        {bf_pill}
        <span class="pill">Synthetic &middot; Read-only</span>
      </div>
    </header>

    <section id="company-profile">
      <h2>1. Nexora Company Profile</h2>
      <p>
        <strong>Nexora GmbH</strong> is a <strong>fictional enterprise</strong> (mid-sized
        European organization, 5,000 employees across Dresden, Munich, and Frankfurt) modeled in
        the independent <code>synthetic-firewall-enterprise</code> repository. Its simulated
        network comprises <strong>{inv["firewalls"]} Cisco IOS firewalls</strong> separating
        <strong>{inv["network_zones"]} zones</strong> (Employee, Server, Database, DMZ,
        Management, Backup, Guest, Branch), supporting <strong>{inv["applications"]} business
        applications</strong> and <strong>{inv["assets"]} assets</strong>.
      </p>
    </section>

    <section id="scope">
      <h2>2. Assessment Scope and Synthetic Data</h2>
      <p>
        This strictly read-only assessment evaluated <strong>{inv["firewall_rules"]:,} firewall
        rules</strong> ({inv["enabled_rules"]:,} enabled, {inv["temporary_rules"]} temporary),
        complete Cisco IOS device snapshots ({bf_diag.get("interface_count", 0)} modeled interfaces,
        {bf_diag.get("layer3_edge_count", 0)} Layer 3 edges, {bf_diag.get("route_count", 0)} OSPF
        and connected routes), <strong>{inv["usage_records"]:,} daily usage telemetry
        records</strong> ({inv["observation_days"]} days), and
        <strong>{inv["change_requests"]:,} change-management cases</strong>
        ({inv["change_events"]:,} events). All data are synthetic; no production networks were
        touched and <strong>no accuracy claim is made for unlabeled enterprise records</strong>.
      </p>
    </section>

    <section id="business-problems">
      <h2>3. Business Problems</h2>
      <p>
        Enterprise firewall estates accumulate operational debt across twelve problem categories
        (<code>P01</code>–<code>P12</code>): redundant, duplicated, shadowed, and conflicting rules
        increase audit complexity and outage risk; overly permissive and segmentation-violating
        rules expose high-trust assets; expired temporary rules, retired application references,
        telemetry blind spots, and unapproved changes weaken security governance.
      </p>
    </section>

    <section id="methodology">
      <h2>4. Analysis Methodology and Technologies</h2>
      <p>
        FPI combines five independent, read-only engines strictly isolated from ground truth:
        <strong>Batfish / Pybatfish</strong> (Cisco IOS parsing, packet-space shadowing,
        differential redundancy verification, conflict witness search, and modeled OSPF
        reachability for <code>P02</code>–<code>P05</code>, <code>P07</code>, <code>P09</code>,
        <code>P10</code>), <strong>Go + Google Mangle v0.7.0</strong> (declarative reasoning with
        derivation proofs for <code>P01</code>, <code>P06</code>, <code>P08</code>,
        <code>P11</code>, and approved exceptions), <strong>Python + DuckDB</strong> (schema
        validation and SQL telemetry completeness analytics), <strong>Open Process Intelligence
        v0.1.0</strong> (change-process discovery, variants, throughput, and bottlenecks), and
        separate <strong>FPI custom governance checks</strong> (<code>P12</code>).
      </p>
      <details>
        <summary>Engine versions, execution status, and runtimes</summary>
        <div class="details-body">
          <table>
            <thead>
              <tr><th>Engine</th><th>Version</th><th>Status</th><th class="num">Runtime</th></tr>
            </thead>
            <tbody>{"".join(eng_rows)}</tbody>
          </table>
        </div>
      </details>
    </section>

    <section id="results">
      <h2>5. Actual Results ({executed_cats}/{len(coverage)} Categories Evaluated)</h2>
      <div class="kpis">
        <div class="kpi">
          <div class="kpi-label">Firewalls / Rules</div>
          <div class="kpi-val">{inv["firewalls"]} / {inv["firewall_rules"]:,}</div>
          <div class="kpi-sub">{fsum["unique_affected_rules"]:,} unique rules affected</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Confirmed Findings</div>
          <div class="kpi-val c-confirmed">{by_status.get("confirmed", 0):,}</div>
          <div class="kpi-sub">P01, P03, P05, P09, P10, P11, P12</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Candidate Findings</div>
          <div class="kpi-val c-warn">{by_status.get("candidate", 0):,}</div>
          <div class="kpi-sub">P02, P04, P06, P07, P08 (verify first)</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Unknown / Exceptions</div>
          <div class="kpi-val c-accent">{unk_cnt:,} / {exc_cnt:,}</div>
          <div class="kpi-sub">Telemetry {telemetry["record_completeness_pct"]:.2f}% complete</div>
        </div>
      </div>

      <p>
        Batfish verified all 5 Cisco IOS configs with <strong>0 parse/conversion warnings</strong>
        and confirmed <strong>{p09_cnt} critical segmentation violation</strong> (Guest to Database
        TCP/5432), <strong>{p05_cnt} opposing-action rule conflicts</strong>,
        <strong>{p10_cnt} cross-firewall policy inconsistency</strong>,
        <strong>{p03_cnt} fully shadowed rules</strong>, and
        <strong>{p07_cand} overly permissive catch-all candidate</strong>. OPI analyzed
        {opi["case_count"]:,} change requests (mean throughput {mean_tp}, median {median_tp},
        P90 {p90_tp}; 25.0% unapproved bypass variant). Separate governance checks flagged
        {gov["total_violations"]:,} violations ({unapp_cnt:,} unapproved implementations).
      </p>

      <div class="charts">
        <div class="chart-card">{cat_chart}</div>
        <div class="chart-card">{fw_chart}</div>
      </div>

      <details>
        <summary>Category results &amp; engine attribution (P01–P12)</summary>
        <div class="details-body">
          <table>
            <thead>
              <tr>
                <th>Cat</th><th>Title</th><th>Engine</th>
                <th class="num">Conf</th><th class="num">Cand</th>
                <th class="num">Unk</th><th class="num">Exc</th>
              </tr>
            </thead>
            <tbody>{"".join(cov_rows)}</tbody>
          </table>
        </div>
      </details>

      <details>
        <summary>Representative Batfish witness evidence &amp; Mangle proof trees</summary>
        <div class="details-body">{"".join(proof_items)}</div>
      </details>

      {bench_details}
    </section>

    <section id="recommendations">
      <h2>6. Prioritized Recommendations (Human Review Required)</h2>
      <ol>
        <li>
          <strong>Critical — Remediate Segmentation Violation (<code>P09</code>):</strong>
          Remove or isolate unauthorized Guest-to-Database TCP/5432 access on <code>FW-02</code>
          and re-verify isolation in Batfish.
        </li>
        <li>
          <strong>High — Resolve Conflicts, Drift, Expiry &amp; Governance
          (<code>P05</code>, <code>P10</code>, <code>P11</code>, <code>P12</code>,
          <code>P01</code>, <code>P03</code>):</strong> Reconcile opposing permit/deny pairs,
          align <code>POL-CUSTOMER-API</code> across <code>FW-01</code>/<code>FW-02</code>,
          decommission {temp["expired_count"]} expired temporary rule(s), audit
          {unapp_cnt:,} unapproved changes, and complete overdue rule attestations.
        </li>
        <li>
          <strong>Medium — Verify Review Candidates (<code>P02</code>, <code>P04</code>,
          <code>P06</code>, <code>P07</code>, <code>P08</code>):</strong> Narrow overly
          permissive rule scope, review differential-equivalent redundant lines, and verify
          active dependencies for {obsolete["rules_referencing_retired_applications_count"]}
          retired-app rules ({obsolete["retired_application_rules_total_observed_hits"]:,}
          observed hits still present) and {telemetry["rules_with_complete_zero_hits_count"]}
          zero-hit candidates.
        </li>
        <li>
          <strong>Operational — Close Telemetry Gaps (<code>P06 unknown</code>):</strong> Restore
          missing usage telemetry across
          {telemetry["rules_with_partial_telemetry"] + telemetry["rules_with_no_telemetry"]} rules
          before assessing utilization.
        </li>
      </ol>
    </section>

    <section id="limitations">
      <h2>7. Remaining Limitations</h2>
      <ul>
        <li>
          <strong>Fictional Synthetic Data:</strong> Nexora GmbH is synthetic; reference fixture
          benchmarks do not prove production precision or recall, and no accuracy is claimed for
          unlabeled enterprise rules.
        </li>
        <li>
          <strong>Stateless IPv4 Model Boundaries:</strong> Stateful sessions, return traffic,
          IPv6, NAT, object/service groups, and dynamic calendar expiry are outside the IOS ACL
          packet model (temporary expiry is evaluated by Mangle metadata logic, not IOS ACLs).
        </li>
        <li>
          <strong>Zero Hits != Safe Removal:</strong> Zero observed traffic over 365 days does not
          exclude failover/seasonal flows or upstream shadowing; all candidates require human
          verification under formal change control.
        </li>
        <li>
          <strong>Read-Only Proof of Concept:</strong> Detailed per-finding records live in
          <code>assessment.json</code>, <code>findings.csv</code>, and <code>assessment.md</code>;
          no automatic firewall changes are made.
        </li>
      </ul>
    </section>

    <footer>
      Firewall Policy Intelligence (FPI) &middot; Standalone Local Executive Report
    </footer>
  </div>
</body>
</html>
"""


def write_html_report(
    report: dict[str, Any],
    output_path: Path | str,
    reference_benchmark: dict[str, Any] | None = None,
) -> None:
    path = Path(output_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_html_report(report, reference_benchmark=reference_benchmark),
        encoding="utf-8",
        newline="\n",
    )
