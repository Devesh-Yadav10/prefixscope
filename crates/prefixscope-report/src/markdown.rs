use std::fmt::Write as _;

use prefixscope_core::{RuleFinding, SessionReport, Severity};

use crate::{RenderOptions, sanitize_options, sanitize_report_secrets};

/// Renders a crisp GitHub PR comment Markdown report with pass/fail badge, KPI table,
/// top rule findings, and per-turn cache stability breakdown.
#[must_use]
pub fn render_markdown(report: &SessionReport, options: &RenderOptions) -> String {
    let clean_report = sanitize_report_secrets(report);
    let clean_opts = sanitize_options(options);
    let report = &clean_report;
    let options = &clean_opts;

    let mut out = String::with_capacity(2048);

    let badge = match options.gate_passed {
        Some(true) => "PASS",
        Some(false) => "FAIL",
        None => {
            if report.findings_by_code.is_empty() && report.overall_expected_hit_rate >= 0.80 {
                "HEALTHY"
            } else {
                "ATTENTION"
            }
        }
    };

    let _ = writeln!(out, "## `prefixscope` KV-Cache Report - **{badge}**\n");
    let safe_sid = escape_md_code(&report.session_id);
    let safe_provider = escape_md_code(&report.provider);
    let safe_model = escape_md_code(&report.model);

    if let Some(path) = &options.trace_path {
        let _ = writeln!(
            out,
            "**Trace:** `{}` | **Session:** `{safe_sid}` | **Provider:** `{safe_provider}` | **Model:** `{safe_model}`\n",
            escape_md_code(path)
        );
    } else {
        let _ = writeln!(
            out,
            "**Session:** `{safe_sid}` | **Provider:** `{safe_provider}` | **Model:** `{safe_model}`\n",
        );
    }

    if let Some(false) = options.gate_passed
        && !options.gate_reasons.is_empty()
    {
        let _ = writeln!(out, "### Gate Failures");
        for r in &options.gate_reasons {
            let _ = writeln!(out, "- {}", escape_md_cell(r));
        }
        let _ = writeln!(out);
    }

    let actual_hit = report
        .overall_actual_hit_rate
        .map(|r| format!("{:.1}%", r * 100.0))
        .unwrap_or_else(|| "n/a".to_string());

    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(out, "| Turns | {} |", report.total_turns);
    let _ = writeln!(
        out,
        "| Expected Cache Hit Rate | **{:.1}%** |",
        report.overall_expected_hit_rate * 100.0
    );
    let _ = writeln!(out, "| Actual Provider Hit Rate | {actual_hit} |");
    let _ = writeln!(
        out,
        "| Total Input Tokens | {} |",
        report.total_input_tokens
    );
    let _ = writeln!(
        out,
        "| Survived Cached Tokens | {} |",
        report.total_survived_cached_tokens
    );
    let _ = writeln!(
        out,
        "| Busted Tokens | **{}** |",
        report.total_busted_tokens
    );
    let _ = writeln!(
        out,
        "| Estimated Input Cost | ${:.4} |",
        report.total_estimated_input_usd
    );
    let _ = writeln!(out, "| Wasted USD | **${:.4}** |", report.total_wasted_usd);
    let _ = writeln!(out, "| Saved USD | ${:.4} |", report.total_saved_usd);
    let _ = writeln!(
        out,
        "| Projected Monthly Waste (1k runs) | ${:.2} |\n",
        report.total_wasted_usd * 1000.0
    );

    let findings: Vec<(usize, &RuleFinding)> = report
        .turns
        .iter()
        .flat_map(|t| t.findings.iter().map(move |f| (t.turn_index, f)))
        .collect();

    if findings.is_empty() {
        let _ = writeln!(
            out,
            "### Findings\n\nNo KV-cache regressions detected across {} turns.\n",
            report.total_turns
        );
    } else {
        let _ = writeln!(out, "### Top Findings ({})\n", findings.len());
        let _ = writeln!(
            out,
            "| Rule | Severity | Turn | JSON Path | Wasted Tokens | Recommended Fix |"
        );
        let _ = writeln!(out, "| --- | --- | ---: | --- | ---: | --- |");
        for (turn_idx, f) in findings.iter().take(20) {
            let sev = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "info",
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | T{} | `{}` | {} | {} |",
                escape_md_code(&f.rule_code),
                sev,
                turn_idx,
                escape_md_code(&f.json_path),
                f.estimated_wasted_tokens,
                escape_md_cell(&f.remediation)
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "### Per-Turn Breakdown\n");
    let _ = writeln!(
        out,
        "| Turn | Input Tokens | Survived | Busted | Hit Rate | Wasted USD | Status |"
    );
    let _ = writeln!(out, "| ---: | ---: | ---: | ---: | ---: | ---: | --- |");
    for turn in &report.turns {
        let hit = turn.actual_hit_rate.unwrap_or(turn.expected_hit_rate) * 100.0;
        let codes: Vec<&str> = turn.findings.iter().map(|f| f.rule_code.as_str()).collect();
        let status = if turn.turn_index == 0 {
            if codes.is_empty() {
                "Cold start".to_string()
            } else {
                format!("`{}` (cold start)", escape_md_code(&codes.join(", ")))
            }
        } else if let Some(div) = &turn.divergence {
            if codes.is_empty() {
                format!("Divergence at `{}`", escape_md_code(&div.json_path))
            } else {
                format!(
                    "`{}` at `{}`",
                    escape_md_code(&codes.join(", ")),
                    escape_md_code(&div.json_path)
                )
            }
        } else if turn.ttl_expired {
            if codes.is_empty() {
                "`PS006` TTL expired".to_string()
            } else {
                format!("`{}` TTL expired", escape_md_code(&codes.join(", ")))
            }
        } else if !codes.is_empty() {
            format!("`{}` (prefix intact)", escape_md_code(&codes.join(", ")))
        } else {
            "Intact".to_string()
        };
        let _ = writeln!(
            out,
            "| T{} | {} | {} | {} | {:.1}% | ${:.4} | {} |",
            turn.turn_index,
            turn.curr_total_tokens,
            turn.survived_cached_tokens,
            turn.busted_tokens,
            hit,
            turn.cost.wasted_usd,
            status
        );
    }

    out
}

/// Sanitizes untrusted text for Markdown table cells (escapes pipes, HTML tags, backticks, and CR/LF).
fn escape_md_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' => out.push_str("&#96;"),
            other => out.push(other),
        }
    }
    out
}

/// Sanitizes untrusted text placed inside inline code spans `` `...` `` inside Markdown tables.
fn escape_md_code(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            '`' => out.push('\''),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}
