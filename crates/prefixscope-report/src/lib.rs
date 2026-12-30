pub mod html;
pub mod json;
pub mod markdown;
pub mod sarif;
pub mod terminal;

use std::path::Path;

use prefixscope_core::{SessionReport, scrub_secrets_in_text};

pub use html::render_html;
pub use json::render_json;
pub use markdown::render_markdown;
pub use sarif::render_sarif;
pub use terminal::render_terminal;

/// Supported report output formats across `audit`, `gate`, and `report` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Terminal,
    Json,
    Sarif,
    Markdown,
    Html,
}

/// Optional contextual metadata passed to report renderers (trace path, CI gate status).
#[derive(Debug, Clone, Default)]
pub struct RenderOptions {
    pub trace_path: Option<String>,
    pub gate_passed: Option<bool>,
    pub gate_reasons: Vec<String>,
    pub min_hit_rate: Option<f64>,
    pub max_wasted_usd: Option<f64>,
}

/// Normalizes a trace file path to a relative forward-slash path against the current working
/// directory, falling back to only the file basename when outside CWD so local filesystem
/// roots (e.g. `D:\Users\...` or `/home/...`) are never leaked into HTML/SARIF/reports.
#[must_use]
pub fn normalize_trace_path(path: &Path) -> String {
    normalize_trace_path_str(&path.to_string_lossy())
}

/// Normalizes a raw trace path string into a relative forward-slash path (or basename if outside CWD).
#[must_use]
pub fn normalize_trace_path_str(raw: &str) -> String {
    let scrubbed = scrub_secrets_in_text(raw.trim());
    if scrubbed.is_empty() {
        return String::new();
    }

    let candidate = Path::new(&scrubbed);
    let looks_windows_abs = scrubbed.len() >= 3
        && scrubbed.as_bytes()[0].is_ascii_alphabetic()
        && scrubbed.as_bytes()[1] == b':'
        && matches!(scrubbed.as_bytes()[2], b'\\' | b'/');
    let looks_unc = scrubbed.starts_with(r"\\") || scrubbed.starts_with("//");
    let looks_unix_abs = scrubbed.starts_with('/');

    if candidate.is_absolute() || looks_windows_abs || looks_unc || looks_unix_abs {
        if let Ok(cwd) = std::env::current_dir()
            && let Ok(rel) = candidate.strip_prefix(&cwd)
        {
            let clean = rel.to_string_lossy().replace('\\', "/");
            if !clean.is_empty() {
                return clean;
            }
        }
        // Fallback outside CWD: basename only (split on both `/` and `\`).
        let basename = scrubbed
            .rsplit(['/', '\\'])
            .find(|seg| !seg.is_empty())
            .unwrap_or("trace.jsonl");
        return basename.to_string();
    }

    let mut clean = scrubbed.replace('\\', "/");
    while let Some(stripped) = clean.strip_prefix("./") {
        clean = stripped.to_string();
    }
    clean
}

/// Returns a copy of `report` with secrets scrubbed from `session_id`, divergence snippets,
/// JSON paths, and rule explanations.
pub(crate) fn sanitize_report_secrets(report: &SessionReport) -> SessionReport {
    let mut clean = report.clone();
    clean.session_id = scrub_secrets_in_text(&clean.session_id);
    for turn in &mut clean.turns {
        if let Some(div) = &mut turn.divergence {
            div.json_path = scrub_secrets_in_text(&div.json_path);
            div.before_snippet = scrub_secrets_in_text(&div.before_snippet);
            div.after_snippet = scrub_secrets_in_text(&div.after_snippet);
        }
        for f in &mut turn.findings {
            f.json_path = scrub_secrets_in_text(&f.json_path);
            f.explanation = scrub_secrets_in_text(&f.explanation);
            f.remediation = scrub_secrets_in_text(&f.remediation);
        }
        if let Some(sf) = &turn.source_file {
            turn.source_file = Some(normalize_trace_path_str(sf));
        }
    }
    clean
}

pub(crate) fn sanitize_options(options: &RenderOptions) -> RenderOptions {
    RenderOptions {
        trace_path: options
            .trace_path
            .as_deref()
            .map(normalize_trace_path_str)
            .filter(|s| !s.is_empty()),
        gate_passed: options.gate_passed,
        gate_reasons: options
            .gate_reasons
            .iter()
            .map(|r| scrub_secrets_in_text(r))
            .collect(),
        min_hit_rate: options.min_hit_rate,
        max_wasted_usd: options.max_wasted_usd,
    }
}

/// Renders a `SessionReport` in the requested format with full `RenderOptions`.
#[must_use]
pub fn render_report(
    report: &SessionReport,
    format: ReportFormat,
    options: &RenderOptions,
) -> String {
    match format {
        ReportFormat::Terminal => render_terminal(report, options),
        ReportFormat::Json => render_json(report, options),
        ReportFormat::Sarif => render_sarif(report, options),
        ReportFormat::Markdown => render_markdown(report, options),
        ReportFormat::Html => render_html(report, options),
    }
}

/// Convenience helper rendering a `SessionReport` with default options.
#[must_use]
pub fn render_summary(report: &SessionReport, format: ReportFormat) -> String {
    render_report(report, format, &RenderOptions::default())
}
