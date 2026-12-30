use std::collections::BTreeMap;
use std::fmt::Write as _;

use prefixscope_core::{RuleFinding, SessionReport, Severity, TurnReport};

use crate::{RenderOptions, sanitize_options, sanitize_report_secrets};

const BAR_WIDTH: usize = 28;

/// Renders a crisp aligned terminal scorecard with KPIs, per-turn ASCII prefix stability bars,
/// exact first-divergence JSON paths, actionable findings, and projected monthly savings.
#[must_use]
pub fn render_terminal(report: &SessionReport, options: &RenderOptions) -> String {
    let clean_report = sanitize_report_secrets(report);
    let clean_opts = sanitize_options(options);
    let report = &clean_report;
    let options = &clean_opts;

    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "=============================================================================="
    );
    let _ = writeln!(out, " prefixscope KV-Cache Audit Scorecard");
    let _ = writeln!(
        out,
        "=============================================================================="
    );
    if let Some(path) = &options.trace_path {
        let _ = writeln!(out, " Trace    : {path}");
    }
    let _ = writeln!(
        out,
        " Session  : {}   Provider: {}   Model: {}   Turns: {}",
        report.session_id, report.provider, report.model, report.total_turns
    );
    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------"
    );

    let expected_pct = report.overall_expected_hit_rate * 100.0;
    let actual_str = report
        .overall_actual_hit_rate
        .map(|r| format!("{:.1}%", r * 100.0))
        .unwrap_or_else(|| "n/a".to_string());
    let monthly_100 = report.total_wasted_usd * 100.0 * 30.0;
    let monthly_1k = report.total_wasted_usd * 1000.0;

    let _ = writeln!(
        out,
        " Expected Hit Rate : {:>6.1}%    Actual Hit Rate  : {:>6}",
        expected_pct, actual_str
    );
    let _ = writeln!(
        out,
        " Total Input Toks  : {:>8}    Survived Cached  : {:>8}    Busted: {:>8}",
        report.total_input_tokens, report.total_survived_cached_tokens, report.total_busted_tokens
    );
    let _ = writeln!(
        out,
        " Est. Input Cost   : ${:>7.4}    Wasted USD       : ${:>7.4}    Saved : ${:>7.4}",
        report.total_estimated_input_usd, report.total_wasted_usd, report.total_saved_usd
    );
    let _ = writeln!(
        out,
        " Projected Savings : ${:.2}/mo @ 1k runs/mo   (${:.2}/mo @ 100 runs/day)",
        monthly_1k, monthly_100
    );

    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------"
    );
    let _ = writeln!(
        out,
        " Per-Turn Prefix Stability  ([#] cached  [!] busted  [+] appended tail)"
    );
    let _ = writeln!(
        out,
        " {:<4} {:<30} {:>7} {:>6} {:>8}  Divergence / Rules",
        "Turn", "Prefix Stability Bar", "Tokens", "Hit%", "Waste$"
    );

    for turn in &report.turns {
        let bar = render_ascii_bar(turn);
        let hit_pct = turn.actual_hit_rate.unwrap_or(turn.expected_hit_rate) * 100.0;
        let status = describe_turn_status(turn);
        let _ = writeln!(
            out,
            " T{:<3} [{}] {:>7} {:>5.1}% ${:>7.4}  {}",
            turn.turn_index, bar, turn.curr_total_tokens, hit_pct, turn.cost.wasted_usd, status
        );
    }

    let all_findings: Vec<(usize, &RuleFinding)> = report
        .turns
        .iter()
        .flat_map(|t| t.findings.iter().map(move |f| (t.turn_index, f)))
        .collect();

    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------"
    );
    if all_findings.is_empty() {
        let _ = writeln!(
            out,
            " Findings : 0 issues detected (prefix cache stayed intact across repeat turns)"
        );
    } else {
        let mut by_code: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, f) in &all_findings {
            let entry = by_code.entry(f.rule_code.as_str()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        let summary_codes: Vec<String> = by_code
            .iter()
            .map(|(code, count)| format!("{code}x{count}"))
            .collect();
        let _ = writeln!(
            out,
            " Findings ({} total: {})",
            all_findings.len(),
            summary_codes.join(", ")
        );
        for (turn_idx, f) in &all_findings {
            let sev = match f.severity {
                Severity::Error => "ERROR",
                Severity::Warning => "WARN ",
                Severity::Info => "INFO ",
            };
            let _ = writeln!(
                out,
                "   [{}] {} (T{}, {}, ~{} wasted tok): {}",
                sev, f.rule_code, turn_idx, f.json_path, f.estimated_wasted_tokens, f.rule_name
            );
            let _ = writeln!(out, "     Why : {}", f.explanation);
            let _ = writeln!(out, "     Fix : {}", f.remediation);
        }
    }

    if let Some(passed) = options.gate_passed {
        let _ = writeln!(
            out,
            "------------------------------------------------------------------------------"
        );
        if passed {
            let _ = writeln!(out, " CI GATE  : PASS");
        } else {
            let _ = writeln!(out, " CI GATE  : FAIL");
            for reason in &options.gate_reasons {
                let _ = writeln!(out, "   - {reason}");
            }
        }
    }

    let _ = writeln!(
        out,
        "=============================================================================="
    );
    out
}

fn render_ascii_bar(turn: &TurnReport) -> String {
    if turn.turn_index == 0 {
        return "~~~~~~~~ COLD START ~~~~~~~~".to_string();
    }
    let total = turn
        .curr_total_tokens
        .max(
            turn.survived_cached_tokens
                .saturating_add(turn.busted_tokens),
        )
        .max(1);
    let survived_chars =
        ((turn.survived_cached_tokens as f64 / total as f64) * BAR_WIDTH as f64).round() as usize;
    let busted_chars = if turn.busted_tokens > 0 {
        (((turn.busted_tokens as f64 / total as f64) * BAR_WIDTH as f64).round() as usize).max(1)
    } else {
        0
    };
    let s = survived_chars.min(BAR_WIDTH);
    let b = busted_chars.min(BAR_WIDTH.saturating_sub(s));
    let tail = BAR_WIDTH.saturating_sub(s.saturating_add(b));

    let mut bar = String::with_capacity(BAR_WIDTH);
    for _ in 0..s {
        bar.push('#');
    }
    for _ in 0..b {
        bar.push('!');
    }
    for _ in 0..tail {
        bar.push('+');
    }
    bar
}

fn describe_turn_status(turn: &TurnReport) -> String {
    if turn.turn_index == 0 {
        return "cold start (initial cache write)".to_string();
    }
    let codes: Vec<&str> = turn.findings.iter().map(|f| f.rule_code.as_str()).collect();
    if let Some(div) = &turn.divergence {
        if codes.is_empty() {
            format!("div @ {} (tok {})", div.json_path, div.token_offset)
        } else {
            format!("[{}] @ {}", codes.join(","), div.json_path)
        }
    } else if turn.ttl_expired {
        if codes.is_empty() {
            "TTL expired".to_string()
        } else {
            format!("[{}] TTL expired", codes.join(","))
        }
    } else if !codes.is_empty() {
        format!("[{}] prefix intact", codes.join(","))
    } else {
        "OK (append-only)".to_string()
    }
}
