use std::collections::BTreeMap;

use prefixscope_core::SessionReport;
use serde::Serialize;

use crate::{RenderOptions, sanitize_options, sanitize_report_secrets};

#[derive(Serialize)]
struct HtmlPayload<'a> {
    report: &'a SessionReport,
    trace_path: Option<&'a str>,
    top_culprit_code: Option<String>,
    top_culprit_count: usize,
    top_culprit_wasted_tokens: u64,
    stabilize_savings_usd: f64,
    stabilize_savings_tokens: u64,
    projected_monthly_waste_usd: f64,
}

/// Renders a completely self-contained zero-CDN static HTML **Prefix Stability Flamegraph**
/// with executive KPI strip, interactive per-turn heatmap bars, click-to-inspect divergence
/// detail panel, rule filters, dark/light theme toggle, and responsive desktop/mobile layout.
#[must_use]
pub fn render_html(report: &SessionReport, options: &RenderOptions) -> String {
    let clean_report = sanitize_report_secrets(report);
    let clean_opts = sanitize_options(options);
    let report = &clean_report;

    let mut rule_tokens: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
    let mut stabilize_savings_usd = 0.0_f64;
    let mut stabilize_savings_tokens = 0_u64;

    for turn in &report.turns {
        let mut turn_has_ps002 = false;
        for f in &turn.findings {
            let entry = rule_tokens.entry(f.rule_code.as_str()).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(f.estimated_wasted_tokens);
            if f.rule_code == "PS002" {
                turn_has_ps002 = true;
            }
        }
        if turn_has_ps002 {
            stabilize_savings_usd += turn.cost.wasted_usd;
            stabilize_savings_tokens = stabilize_savings_tokens.saturating_add(turn.busted_tokens);
        }
    }

    let top = rule_tokens
        .iter()
        .max_by_key(|(_, (count, tokens))| (*tokens, *count))
        .map(|(code, (count, tokens))| ((*code).to_string(), *count, *tokens));

    let (top_culprit_code, top_culprit_count, top_culprit_wasted_tokens) = match top {
        Some((code, count, tokens)) => (Some(code), count, tokens),
        None => (None, 0, 0),
    };

    let payload = HtmlPayload {
        report,
        trace_path: clean_opts.trace_path.as_deref(),
        top_culprit_code,
        top_culprit_count,
        top_culprit_wasted_tokens,
        stabilize_savings_usd,
        stabilize_savings_tokens,
        projected_monthly_waste_usd: report.total_wasted_usd * 1000.0,
    };

    // Escape `<`, `>`, `&` in JSON script payload to prevent any script-tag breakout or XSS.
    let raw_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let safe_json = raw_json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");

    let safe_title = escape_html(&format!("prefixscope: {}", report.session_id));

    // Single-pass template substitution so user-controlled values containing placeholder tokens
    // (such as `__PAYLOAD_JSON__` in `session_id`) are never re-expanded.
    render_template_single_pass(
        HTML_TEMPLATE,
        &[("__TITLE__", &safe_title), ("__PAYLOAD_JSON__", &safe_json)],
    )
}

fn render_template_single_pass(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 1024);
    let mut cursor = 0usize;

    while cursor < template.len() {
        let mut next_match: Option<(usize, &str, &str)> = None;
        for &(needle, value) in replacements {
            if let Some(rel) = template[cursor..].find(needle) {
                let pos = cursor + rel;
                if next_match.is_none_or(|(best_pos, _, _)| pos < best_pos) {
                    next_match = Some((pos, needle, value));
                }
            }
        }
        match next_match {
            Some((pos, needle, value)) => {
                out.push_str(&template[cursor..pos]);
                out.push_str(value);
                cursor = pos + needle.len();
            }
            None => {
                out.push_str(&template[cursor..]);
                break;
            }
        }
    }

    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>__TITLE__</title>
<style>
  :root {
    --bg: #0b0f17;
    --bg-elev: #121826;
    --bg-card: #161e2e;
    --bg-subtle: #1d273b;
    --border: #26334d;
    --border-strong: #3a4d70;
    --text: #e6edf7;
    --text-muted: #93a4be;
    --text-dim: #6f819e;
    --accent: #38bdf8;
    --green: #22c55e;
    --green-soft: rgba(34, 197, 94, 0.16);
    --red: #ef4444;
    --red-soft: rgba(239, 68, 68, 0.18);
    --amber: #f59e0b;
    --amber-soft: rgba(245, 158, 11, 0.18);
    --cold: #64748b;
    --cold-soft: rgba(100, 116, 139, 0.22);
    --code-bg: #0a0e16;
    --shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
    --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }

  [data-theme="light"] {
    --bg: #f4f6fa;
    --bg-elev: #ffffff;
    --bg-card: #ffffff;
    --bg-subtle: #eef2f8;
    --border: #d7e0ee;
    --border-strong: #b6c6de;
    --text: #0f172a;
    --text-muted: #475569;
    --text-dim: #64748b;
    --accent: #0284c7;
    --green: #16a34a;
    --green-soft: rgba(22, 163, 74, 0.12);
    --red: #dc2626;
    --red-soft: rgba(220, 38, 38, 0.12);
    --amber: #d97706;
    --amber-soft: rgba(217, 119, 6, 0.14);
    --cold: #64748b;
    --cold-soft: rgba(100, 116, 139, 0.15);
    --code-bg: #f8fafc;
    --shadow: 0 8px 24px rgba(15, 23, 42, 0.08);
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-sans);
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }

  .app {
    max-width: 1440px;
    margin: 0 auto;
    padding: 20px 20px 44px;
  }

  .topbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding-bottom: 16px;
    margin-bottom: 18px;
    border-bottom: 1px solid var(--border);
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }

  .logo {
    width: 36px;
    height: 36px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--green), var(--accent));
    display: grid;
    place-items: center;
    color: #061018;
    font-weight: 800;
    font-family: var(--font-mono);
    font-size: 14px;
    flex-shrink: 0;
  }

  .brand h1 {
    margin: 0;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }

  .brand-sub {
    font-size: 12px;
    color: var(--text-muted);
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 2px;
  }

  .meta-pill {
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--bg-subtle);
    border: 1px solid var(--border);
    color: var(--text-muted);
    max-width: 260px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .controls {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .btn {
    appearance: none;
    border: 1px solid var(--border);
    background: var(--bg-card);
    color: var(--text);
    padding: 7px 12px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .btn:hover { border-color: var(--border-strong); background: var(--bg-subtle); }
  .btn.active {
    border-color: var(--accent);
    background: rgba(56, 189, 248, 0.14);
    color: var(--accent);
  }

  /* Executive KPI Strip */
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }

  .kpi-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
    box-shadow: var(--shadow);
    min-width: 0;
  }

  .kpi-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
    margin-bottom: 6px;
  }

  .kpi-value {
    font-size: 24px;
    font-weight: 800;
    font-family: var(--font-mono);
    letter-spacing: -0.03em;
    line-height: 1.15;
    margin-bottom: 6px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .kpi-sub {
    font-size: 12px;
    color: var(--text-muted);
  }

  .val-good { color: var(--green); }
  .val-warn { color: var(--amber); }
  .val-bad { color: var(--red); }
  .val-accent { color: var(--accent); }

  .mini-track {
    height: 5px;
    border-radius: 999px;
    background: var(--bg-subtle);
    overflow: hidden;
    margin-top: 8px;
  }
  .mini-fill {
    height: 100%;
    border-radius: 999px;
    transition: width 0.25s ease;
  }

  /* Filter Toolbar */
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 14px;
  }

  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }

  .legend {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 14px;
    font-size: 12px;
    color: var(--text-muted);
  }

  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .swatch {
    width: 11px;
    height: 11px;
    border-radius: 3px;
    display: inline-block;
  }

  /* Main Split Workspace */
  .workspace {
    display: grid;
    grid-template-columns: minmax(0, 1.3fr) minmax(340px, 1fr);
    gap: 16px;
    align-items: start;
  }

  .panel {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 14px;
    box-shadow: var(--shadow);
    overflow: hidden;
  }

  .panel-header {
    padding: 13px 16px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    background: var(--bg-elev);
  }

  .panel-title {
    margin: 0;
    font-size: 14px;
    font-weight: 700;
  }

  .panel-hint {
    font-size: 12px;
    color: var(--text-muted);
  }

  /* Heatmap Rows */
  .heatmap-list {
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .turn-row {
    width: 100%;
    text-align: left;
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 12px;
    cursor: pointer;
    color: inherit;
    font-family: inherit;
    transition: border-color 0.14s ease, transform 0.1s ease, background 0.14s ease;
  }

  .turn-row:hover {
    border-color: var(--border-strong);
    background: var(--bg-subtle);
  }

  .turn-row.selected {
    border-color: var(--accent);
    box-shadow: 0 0 0 1px var(--accent);
    background: var(--bg-subtle);
  }

  .turn-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 7px;
    flex-wrap: wrap;
  }

  .turn-id-group {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .turn-num {
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 800;
    padding: 2px 7px;
    border-radius: 6px;
    background: var(--bg-card);
    border: 1px solid var(--border);
  }

  .turn-toks {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text-muted);
  }

  .turn-metrics {
    display: flex;
    align-items: center;
    gap: 10px;
    font-family: var(--font-mono);
    font-size: 12px;
  }

  .bar-shell {
    position: relative;
    height: 22px;
    width: 100%;
    border-radius: 6px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    overflow: hidden;
    display: flex;
  }

  .seg {
    height: 100%;
    position: relative;
    transition: width 0.2s ease;
  }
  .seg-survived { background: linear-gradient(90deg, #15803d, var(--green)); }
  .seg-busted {
    background: repeating-linear-gradient(
      -45deg,
      var(--red),
      var(--red) 6px,
      #b91c1c 6px,
      #b91c1c 12px
    );
    border-left: 2px solid #ffffff;
  }
  .seg-tail { background: linear-gradient(90deg, #b45309, var(--amber)); }
  .seg-cold { background: linear-gradient(90deg, #475569, var(--cold)); }

  .turn-path {
    margin-top: 6px;
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 999px;
    border: 1px solid transparent;
  }
  .badge-error { background: var(--red-soft); color: var(--red); border-color: rgba(239, 68, 68, 0.35); }
  .badge-warning { background: var(--amber-soft); color: var(--amber); border-color: rgba(245, 158, 11, 0.35); }
  .badge-good { background: var(--green-soft); color: var(--green); border-color: rgba(34, 197, 94, 0.35); }
  .badge-cold { background: var(--cold-soft); color: var(--text-muted); border-color: var(--border); }

  /* Inspector Panel */
  .inspector {
    position: sticky;
    top: 16px;
  }

  .inspector-body {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .stat-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .stat-box {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 10px 12px;
  }

  .stat-box .lbl {
    font-size: 11px;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .stat-box .num {
    font-family: var(--font-mono);
    font-size: 16px;
    font-weight: 700;
    margin-top: 2px;
  }

  .section-title {
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
    margin: 0 0 8px;
  }

  .div-box {
    background: var(--bg-elev);
    border: 1px solid rgba(239, 68, 68, 0.38);
    border-radius: 10px;
    padding: 12px;
  }

  .div-meta {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    margin-bottom: 10px;
    font-family: var(--font-mono);
    font-size: 12px;
  }

  .div-meta-item span {
    display: block;
    font-size: 10px;
    color: var(--text-dim);
    text-transform: uppercase;
    font-family: var(--font-sans);
  }

  .div-meta-item strong {
    word-break: break-all;
  }

  .diff-pair {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 8px;
  }

  .diff-block {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
  }

  .diff-block.before { border-left: 3px solid var(--red); }
  .diff-block.after { border-left: 3px solid var(--green); }

  .diff-tag {
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
    margin-bottom: 4px;
  }

  pre.snippet {
    margin: 0;
    font-family: var(--font-mono);
    font-size: 11.5px;
    white-space: pre-wrap;
    word-break: break-word;
    overflow-x: auto;
    color: var(--text);
  }

  .finding-card {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .finding-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .finding-desc {
    font-size: 13px;
    color: var(--text);
    margin: 0;
  }

  .fix-box {
    background: var(--green-soft);
    border: 1px solid rgba(34, 197, 94, 0.35);
    border-radius: 8px;
    padding: 9px 11px;
    font-size: 12.5px;
    color: var(--text);
  }

  .fix-box strong {
    color: var(--green);
    display: block;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 3px;
  }

  .healthy-box {
    background: var(--green-soft);
    border: 1px solid rgba(34, 197, 94, 0.35);
    border-radius: 10px;
    padding: 14px;
    font-size: 13px;
  }

  .empty-state {
    padding: 28px 16px;
    text-align: center;
    color: var(--text-muted);
    font-size: 13px;
  }

  /* Responsive Breakpoints (1440px -> 960px -> 390px) */
  @media (max-width: 1140px) {
    .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  }
  @media (max-width: 960px) {
    .workspace { grid-template-columns: minmax(0, 1fr); }
    .inspector { position: static; }
  }
  @media (max-width: 640px) {
    .app { padding: 12px 12px 32px; }
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .kpi-card:last-child { grid-column: span 2; }
    .kpi-value { font-size: 20px; }
    .div-meta { grid-template-columns: minmax(0, 1fr); }
  }
</style>
</head>
<body>
<div class="app">
  <header class="topbar">
    <div class="brand">
      <div class="logo">PS</div>
      <div>
        <h1>prefixscope: Prefix Stability Flamegraph</h1>
        <div class="brand-sub" id="meta-strip"></div>
      </div>
    </div>
    <div class="controls">
      <button type="button" class="btn active" id="btn-scale-prop">Proportional Scale</button>
      <button type="button" class="btn" id="btn-scale-norm">100% Normalized</button>
      <button type="button" class="btn" id="btn-theme">Light Mode</button>
    </div>
  </header>

  <section class="kpi-grid" id="kpi-strip"></section>

  <div class="toolbar">
    <div class="filters" id="filter-bar"></div>
    <div class="legend">
      <span class="legend-item"><span class="swatch" style="background: var(--green)"></span>Survived KV Cache</span>
      <span class="legend-item"><span class="swatch" style="background: var(--red)"></span>Busted / Divergence</span>
      <span class="legend-item"><span class="swatch" style="background: var(--amber)"></span>Appended Tail</span>
      <span class="legend-item"><span class="swatch" style="background: var(--cold)"></span>Cold Start</span>
    </div>
  </div>

  <main class="workspace">
    <section class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Per-Turn Prefix Stability Heatmap</h2>
        <span class="panel-hint" id="turn-count-hint">Click any turn to inspect</span>
      </div>
      <div class="heatmap-list" id="heatmap-list"></div>
    </section>

    <aside class="panel inspector">
      <div class="panel-header">
        <h2 class="panel-title" id="inspector-title">Turn Inspector</h2>
        <span id="inspector-badge"></span>
      </div>
      <div class="inspector-body" id="inspector-body"></div>
    </aside>
  </main>
</div>

<script id="prefixscope-data" type="application/json">__PAYLOAD_JSON__</script>
<script>
(function () {
  "use strict";
  const payload = JSON.parse(document.getElementById("prefixscope-data").textContent || "{}");
  const report = payload.report || { turns: [], findings_by_code: {} };
  const turns = Array.isArray(report.turns) ? report.turns : [];

  let scaleMode = "proportional";
  let activeFilter = "ALL";
  let selectedRowIdx = findDefaultSelectedRow(turns);

  function findDefaultSelectedRow(list) {
    const firstBustedIdx = list.findIndex((t) => t.busted_tokens > 0 || (t.findings && t.findings.length > 0));
    if (firstBustedIdx >= 0) return firstBustedIdx;
    if (list.length > 1) return 1;
    return list.length > 0 ? 0 : -1;
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function fmtUsd(v) {
    const num = Number(v || 0);
    if (num === 0) return "$0.0000";
    if (num >= 1) return "$" + num.toFixed(2);
    return "$" + num.toFixed(4);
  }

  function fmtPct(v) {
    return (Number(v || 0) * 100).toFixed(1) + "%";
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderMeta() {
    const strip = document.getElementById("meta-strip");
    strip.innerHTML = "";
    const pills = [
      "session: " + (report.session_id || "unknown"),
      "provider: " + (report.provider || "unknown"),
      "model: " + (report.model || "unknown"),
      "turns: " + (report.total_turns || turns.length)
    ];
    if (payload.trace_path) pills.push("trace: " + payload.trace_path);
    pills.forEach((txt) => strip.appendChild(el("span", "meta-pill", txt)));
  }

  function renderKpis() {
    const strip = document.getElementById("kpi-strip");
    strip.innerHTML = "";

    const effectiveHit =
      report.overall_actual_hit_rate !== null && report.overall_actual_hit_rate !== undefined
        ? report.overall_actual_hit_rate
        : report.overall_expected_hit_rate || 0;
    const hitClass = effectiveHit >= 0.85 ? "val-good" : effectiveHit >= 0.6 ? "val-warn" : "val-bad";
    const fillColor = effectiveHit >= 0.85 ? "var(--green)" : effectiveHit >= 0.6 ? "var(--amber)" : "var(--red)";

    const c1 = el("div", "kpi-card");
    c1.appendChild(el("div", "kpi-label", "Overall Cache Hit Rate"));
    c1.appendChild(el("div", "kpi-value " + hitClass, fmtPct(effectiveHit)));
    const actualSub =
      report.overall_actual_hit_rate !== null && report.overall_actual_hit_rate !== undefined
        ? "Simulated: " + fmtPct(report.overall_expected_hit_rate) + " | Actual: " + fmtPct(report.overall_actual_hit_rate)
        : "Simulated KV block hit rate across repeat turns";
    c1.appendChild(el("div", "kpi-sub", actualSub));
    const track = el("div", "mini-track");
    const fill = el("div", "mini-fill");
    fill.style.width = Math.max(2, Math.min(100, effectiveHit * 100)).toFixed(1) + "%";
    fill.style.background = fillColor;
    track.appendChild(fill);
    c1.appendChild(track);
    strip.appendChild(c1);

    const bustedTurns = turns.filter((t) => t.busted_tokens > 0).length;
    const c2 = el("div", "kpi-card");
    c2.appendChild(el("div", "kpi-label", "Wasted Tokens"));
    c2.appendChild(
      el("div", "kpi-value " + (report.total_busted_tokens > 0 ? "val-bad" : "val-good"), fmtNum(report.total_busted_tokens))
    );
    c2.appendChild(
      el("div", "kpi-sub", bustedTurns + " busted turn(s) out of " + Math.max(0, turns.length - 1) + " repeat turns")
    );
    strip.appendChild(c2);

    const c3 = el("div", "kpi-card");
    c3.appendChild(el("div", "kpi-label", "Wasted USD"));
    c3.appendChild(
      el("div", "kpi-value " + (report.total_wasted_usd > 0 ? "val-bad" : "val-good"), fmtUsd(report.total_wasted_usd))
    );
    c3.appendChild(
      el("div", "kpi-sub", "Projected: " + fmtUsd(payload.projected_monthly_waste_usd) + "/mo @ 1k runs")
    );
    strip.appendChild(c3);

    const c4 = el("div", "kpi-card");
    c4.appendChild(el("div", "kpi-label", "Top Culprit Rule"));
    if (payload.top_culprit_code) {
      c4.appendChild(el("div", "kpi-value val-warn", payload.top_culprit_code));
      c4.appendChild(
        el("div", "kpi-sub", payload.top_culprit_count + " hit(s), ~" + fmtNum(payload.top_culprit_wasted_tokens) + " wasted tokens")
      );
    } else {
      c4.appendChild(el("div", "kpi-value val-good", "NONE"));
      c4.appendChild(el("div", "kpi-sub", "Zero cache-bust rules triggered"));
    }
    strip.appendChild(c4);

    const c5 = el("div", "kpi-card");
    c5.appendChild(el("div", "kpi-label", "Stabilize Savings Est."));
    const stabUsd = Number(payload.stabilize_savings_usd || 0);
    c5.appendChild(el("div", "kpi-value val-accent", fmtUsd(stabUsd)));
    const stabSub =
      stabUsd > 0
        ? "--stabilize saves ~" + fmtNum(payload.stabilize_savings_tokens) + " tok (" + fmtUsd(stabUsd * 1000) + "/mo)"
        : "Total fixable waste: " + fmtUsd(report.total_wasted_usd) + "/session";
    c5.appendChild(el("div", "kpi-sub", stabSub));
    strip.appendChild(c5);
  }

  function renderFilters() {
    const bar = document.getElementById("filter-bar");
    bar.innerHTML = "";
    const codes = Object.keys(report.findings_by_code || {}).sort();
    const items = [
      { id: "ALL", label: "All Turns (" + turns.length + ")" },
      { id: "BUSTED", label: "Busted Only (" + turns.filter((t) => t.busted_tokens > 0 || (t.findings && t.findings.length > 0)).length + ")" }
    ];
    codes.forEach((code) => {
      items.push({ id: code, label: code + " (" + report.findings_by_code[code] + ")" });
    });

    items.forEach((item) => {
      const b = el("button", "btn" + (activeFilter === item.id ? " active" : ""), item.label);
      b.type = "button";
      b.addEventListener("click", () => {
        activeFilter = item.id;
        renderFilters();
        renderHeatmap();
      });
      bar.appendChild(b);
    });
  }

  function filteredEntries() {
    const entries = turns.map((turn, rowIdx) => ({ turn, rowIdx }));
    if (activeFilter === "ALL") return entries;
    if (activeFilter === "BUSTED") {
      return entries.filter(({ turn }) => turn.busted_tokens > 0 || (turn.findings && turn.findings.length > 0));
    }
    return entries.filter(({ turn }) => (turn.findings || []).some((f) => f.rule_code === activeFilter));
  }

  function renderHeatmap() {
    const list = document.getElementById("heatmap-list");
    list.innerHTML = "";
    const visible = filteredEntries();
    document.getElementById("turn-count-hint").textContent =
      "Showing " + visible.length + " of " + turns.length + " turns (click to inspect)";

    if (visible.length === 0) {
      list.appendChild(el("div", "empty-state", "No turns match the active filter."));
      return;
    }

    const maxTokens = Math.max(
      1,
      ...turns.map((t) => Math.max(t.curr_total_tokens || 0, (t.survived_cached_tokens || 0) + (t.busted_tokens || 0)))
    );

    visible.forEach(({ turn, rowIdx }) => {
      const row = el("button", "turn-row" + (rowIdx === selectedRowIdx ? " selected" : ""));
      row.type = "button";
      row.setAttribute("data-row", String(rowIdx));
      row.setAttribute("data-turn", String(turn.turn_index));

      const top = el("div", "turn-top");
      const left = el("div", "turn-id-group");
      left.appendChild(el("span", "turn-num", "T" + turn.turn_index));
      left.appendChild(el("span", "turn-toks", fmtNum(turn.curr_total_tokens) + " tok"));

      if (turn.turn_index === 0) {
        left.appendChild(el("span", "badge badge-cold", "COLD START"));
      } else if (turn.findings && turn.findings.length > 0) {
        turn.findings.forEach((f) => {
          const bCls = f.severity === "warning" ? "badge badge-warning" : "badge badge-error";
          left.appendChild(el("span", bCls, f.rule_code));
        });
      } else if (turn.busted_tokens > 0) {
        left.appendChild(el("span", "badge badge-error", "BUSTED"));
      } else {
        left.appendChild(el("span", "badge badge-good", "INTACT"));
      }

      const right = el("div", "turn-metrics");
      const hitVal =
        turn.actual_hit_rate !== null && turn.actual_hit_rate !== undefined
          ? turn.actual_hit_rate
          : turn.expected_hit_rate || 0;
      const hitSpan = el(
        "span",
        turn.turn_index === 0 ? "" : hitVal >= 0.8 ? "val-good" : hitVal >= 0.5 ? "val-warn" : "val-bad",
        turn.turn_index === 0 ? "cold" : fmtPct(hitVal)
      );
      right.appendChild(hitSpan);
      if (turn.cost && turn.cost.wasted_usd > 0) {
        right.appendChild(el("span", "val-bad", "-" + fmtUsd(turn.cost.wasted_usd)));
      }

      top.appendChild(left);
      top.appendChild(right);
      row.appendChild(top);

      const barShell = el("div", "bar-shell");
      const denom = scaleMode === "proportional"
        ? maxTokens
        : Math.max(1, turn.curr_total_tokens || 1, (turn.survived_cached_tokens || 0) + (turn.busted_tokens || 0));

      if (turn.turn_index === 0) {
        const w = Math.max(4, Math.min(100, ((turn.curr_total_tokens || 0) / denom) * 100));
        const seg = el("div", "seg seg-cold");
        seg.style.width = w.toFixed(2) + "%";
        seg.title = "Cold start prompt: " + fmtNum(turn.curr_total_tokens) + " tokens";
        barShell.appendChild(seg);
      } else {
        const survived = Number(turn.survived_cached_tokens || 0);
        const busted = Number(turn.busted_tokens || 0);
        const tail = Math.max(0, Number(turn.curr_total_tokens || 0) - survived - busted);

        if (survived > 0) {
          const sEl = el("div", "seg seg-survived");
          sEl.style.width = ((survived / denom) * 100).toFixed(2) + "%";
          sEl.title = "Survived cached KV blocks: " + fmtNum(survived) + " tokens";
          barShell.appendChild(sEl);
        }
        if (busted > 0) {
          const bEl = el("div", "seg seg-busted");
          bEl.style.width = Math.max(2, (busted / denom) * 100).toFixed(2) + "%";
          bEl.title = "Busted KV cache prefix: " + fmtNum(busted) + " tokens";
          barShell.appendChild(bEl);
        }
        if (tail > 0) {
          const tEl = el("div", "seg seg-tail");
          tEl.style.width = Math.max(1.5, (tail / denom) * 100).toFixed(2) + "%";
          tEl.title = "Newly appended tail: " + fmtNum(tail) + " tokens";
          barShell.appendChild(tEl);
        }
      }
      row.appendChild(barShell);

      const pathLine = turn.divergence
        ? "First divergence: " + turn.divergence.json_path + " (byte " + fmtNum(turn.divergence.byte_offset) + ", tok " + fmtNum(turn.divergence.token_offset) + ")"
        : turn.ttl_expired
        ? "Cache TTL expired after " + fmtNum(turn.elapsed_since_prev_seconds) + "s"
        : turn.turn_index === 0
        ? "Initial prompt written to KV cache"
        : "Append-only prefix preserved (" + fmtNum(turn.survived_cached_tokens) + " cached tokens reused)";
      row.appendChild(el("div", "turn-path", pathLine));

      row.addEventListener("click", () => {
        selectedRowIdx = rowIdx;
        renderHeatmap();
        renderInspector();
      });

      list.appendChild(row);
    });
  }

  function renderInspector() {
    const title = document.getElementById("inspector-title");
    const badgeHost = document.getElementById("inspector-badge");
    const body = document.getElementById("inspector-body");
    badgeHost.innerHTML = "";
    body.innerHTML = "";

    const turn = (selectedRowIdx >= 0 && selectedRowIdx < turns.length) ? turns[selectedRowIdx] : turns[0];
    if (!turn) {
      title.textContent = "Turn Inspector";
      body.appendChild(el("div", "empty-state", "No turns present in this trace."));
      return;
    }

    title.textContent = "Turn T" + turn.turn_index + " Detail (Row #" + (selectedRowIdx >= 0 ? selectedRowIdx + 1 : 1) + ")";
    if (turn.turn_index === 0) {
      badgeHost.appendChild(el("span", "badge badge-cold", "COLD START"));
    } else if (turn.busted_tokens > 0 || (turn.findings && turn.findings.length > 0)) {
      badgeHost.appendChild(el("span", "badge badge-error", "CACHE BUST"));
    } else {
      badgeHost.appendChild(el("span", "badge badge-good", "PREFIX INTACT"));
    }

    const grid = el("div", "stat-grid");
    const stats = [
      { lbl: "Survived Cached", num: fmtNum(turn.survived_cached_tokens) + " tok", cls: "val-good" },
      { lbl: "Busted Prefix", num: fmtNum(turn.busted_tokens) + " tok", cls: turn.busted_tokens > 0 ? "val-bad" : "" },
      {
        lbl: "Hit Rate (Exp / Act)",
        num:
          fmtPct(turn.expected_hit_rate) +
          " / " +
          (turn.actual_hit_rate !== null && turn.actual_hit_rate !== undefined ? fmtPct(turn.actual_hit_rate) : "n/a"),
        cls: ""
      },
      {
        lbl: "Turn Cost / Waste",
        num: fmtUsd(turn.cost && turn.cost.estimated_input_usd) + " / " + fmtUsd(turn.cost && turn.cost.wasted_usd),
        cls: turn.cost && turn.cost.wasted_usd > 0 ? "val-bad" : ""
      }
    ];
    stats.forEach((s) => {
      const box = el("div", "stat-box");
      box.appendChild(el("div", "lbl", s.lbl));
      box.appendChild(el("div", "num " + s.cls, s.num));
      grid.appendChild(box);
    });
    body.appendChild(grid);

    if (turn.divergence) {
      const divSec = el("div");
      divSec.appendChild(el("h3", "section-title", "Exact First Divergence"));
      const box = el("div", "div-box");
      const meta = el("div", "div-meta");
      const fields = [
        ["JSON Path", turn.divergence.json_path],
        ["Segment", turn.divergence.segment_kind],
        ["Byte Offset", fmtNum(turn.divergence.byte_offset)],
        ["Token Offset", fmtNum(turn.divergence.token_offset)]
      ];
      fields.forEach(([k, v]) => {
        const item = el("div", "div-meta-item");
        item.appendChild(el("span", "", k));
        item.appendChild(el("strong", "", v));
        meta.appendChild(item);
      });
      box.appendChild(meta);

      const pair = el("div", "diff-pair");
      const beforeBlock = el("div", "diff-block before");
      beforeBlock.appendChild(el("div", "diff-tag", "Before (Turn T" + Math.max(0, turn.turn_index - 1) + ")"));
      beforeBlock.appendChild(el("pre", "snippet", turn.divergence.before_snippet || ""));
      pair.appendChild(beforeBlock);

      const afterBlock = el("div", "diff-block after");
      afterBlock.appendChild(el("div", "diff-tag", "After (Turn T" + turn.turn_index + ")"));
      afterBlock.appendChild(el("pre", "snippet", turn.divergence.after_snippet || ""));
      pair.appendChild(afterBlock);

      box.appendChild(pair);
      divSec.appendChild(box);
      body.appendChild(divSec);
    }

    if (turn.findings && turn.findings.length > 0) {
      const fSec = el("div");
      fSec.appendChild(el("h3", "section-title", "Root-Cause Findings (" + turn.findings.length + ")"));
      turn.findings.forEach((f) => {
        const card = el("div", "finding-card");
        const head = el("div", "finding-head");
        const bCls = f.severity === "warning" ? "badge badge-warning" : "badge badge-error";
        head.appendChild(el("span", bCls, f.rule_code + " | " + f.rule_name));
        head.appendChild(el("span", "turn-toks", "~" + fmtNum(f.estimated_wasted_tokens) + " wasted tok"));
        card.appendChild(head);
        card.appendChild(el("p", "finding-desc", f.explanation));
        const fix = el("div", "fix-box");
        fix.appendChild(el("strong", "", "Recommended Fix"));
        fix.appendChild(document.createTextNode(f.remediation));
        card.appendChild(fix);
        fSec.appendChild(card);
      });
      body.appendChild(fSec);
    } else if (!turn.divergence) {
      const ok = el("div", "healthy-box");
      if (turn.turn_index === 0) {
        ok.textContent = "Cold start turn: initial tools, system prompt, and opening user message populate the provider KV-cache.";
      } else {
        ok.textContent = "Prefix intact: zero divergence detected. Prior KV blocks stayed aligned and new messages were strictly appended to the tail.";
      }
      body.appendChild(ok);
    }
  }

  const btnProp = document.getElementById("btn-scale-prop");
  const btnNorm = document.getElementById("btn-scale-norm");
  btnProp.addEventListener("click", () => {
    scaleMode = "proportional";
    btnProp.classList.add("active");
    btnNorm.classList.remove("active");
    renderHeatmap();
  });
  btnNorm.addEventListener("click", () => {
    scaleMode = "normalized";
    btnNorm.classList.add("active");
    btnProp.classList.remove("active");
    renderHeatmap();
  });

  const btnTheme = document.getElementById("btn-theme");
  btnTheme.addEventListener("click", () => {
    const html = document.documentElement;
    const isDark = html.getAttribute("data-theme") !== "light";
    html.setAttribute("data-theme", isDark ? "light" : "dark");
    btnTheme.textContent = isDark ? "Dark Mode" : "Light Mode";
  });

  document.addEventListener("keydown", (ev) => {
    const visible = filteredEntries();
    if (visible.length === 0) return;
    const curPos = visible.findIndex((entry) => entry.rowIdx === selectedRowIdx);
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      const next = visible[Math.min(visible.length - 1, curPos + 1)];
      selectedRowIdx = next.rowIdx;
      renderHeatmap();
      renderInspector();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      const prev = visible[Math.max(0, (curPos < 0 ? 1 : curPos) - 1)];
      selectedRowIdx = prev.rowIdx;
      renderHeatmap();
      renderInspector();
    }
  });

  renderMeta();
  renderKpis();
  renderFilters();
  renderHeatmap();
  renderInspector();
})();
</script>
</body>
</html>
"##;
