use prefixscope_core::SessionReport;
use serde::Serialize;

use crate::{RenderOptions, sanitize_options, sanitize_report_secrets};

#[derive(Serialize)]
struct GateJsonReport<'a> {
    gate_passed: bool,
    gate_reasons: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    min_hit_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_wasted_usd: Option<f64>,
    #[serde(flatten)]
    report: &'a SessionReport,
}

/// Renders structured pretty-printed JSON (`SessionReport`, enriched with gate fields when
/// invoked by `prefixscope gate`), scrubbing any secrets in snippets/metadata.
#[must_use]
pub fn render_json(report: &SessionReport, options: &RenderOptions) -> String {
    let clean_report = sanitize_report_secrets(report);
    let clean_opts = sanitize_options(options);

    if let Some(passed) = clean_opts.gate_passed {
        let payload = GateJsonReport {
            gate_passed: passed,
            gate_reasons: &clean_opts.gate_reasons,
            min_hit_rate: clean_opts.min_hit_rate,
            max_wasted_usd: clean_opts.max_wasted_usd,
            report: &clean_report,
        };
        return serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    }
    serde_json::to_string_pretty(&clean_report).unwrap_or_else(|_| "{}".to_string())
}
