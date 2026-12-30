use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use prefixscope_core::{SessionReport, preserve_order_json_string, scrub_secrets_in_text};
use prefixscope_harnesses::{AuditBatchResult, AuditOptions, audit_paths};
use prefixscope_proxy::{ProxyConfig, ProxyHandle, Stabilizer, start_proxy};
use prefixscope_report::{RenderOptions, normalize_trace_path, render_html, render_json};
use prefixscope_rules::RuleRegistry;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use serde_json::{Value, json};

const VALID_PROVIDERS: &[&str] = &["auto", "anthropic", "openai", "gemini", "vllm", "sglang"];
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

fn py_value_err(msg: impl AsRef<str>) -> PyErr {
    PyValueError::new_err(scrub_secrets_in_text(msg.as_ref()))
}

fn py_runtime_err(msg: impl AsRef<str>) -> PyErr {
    PyRuntimeError::new_err(scrub_secrets_in_text(msg.as_ref()))
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn format_bind_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn validate_provider_override(provider: Option<String>) -> PyResult<Option<String>> {
    let Some(raw) = provider else {
        return Ok(None);
    };
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized == "auto" {
        return Ok(None);
    }
    if !VALID_PROVIDERS.contains(&normalized.as_str()) {
        return Err(py_value_err(format!(
            "unknown provider `{raw}` (valid providers: {})",
            VALID_PROVIDERS.join(", ")
        )));
    }
    let canonical = if normalized == "sglang" {
        "vllm".to_string()
    } else {
        normalized
    };
    Ok(Some(canonical))
}

fn combine_session_reports(sessions: Vec<SessionReport>) -> Option<SessionReport> {
    if sessions.is_empty() {
        return None;
    }
    let batch = AuditBatchResult {
        files: Vec::new(),
        sessions,
        warnings: Vec::new(),
        total_files: 0,
        total_lines: 0,
        elapsed_ms: 0.0,
    };
    batch.combined_report()
}

/// Returns all registered cache-bust rule codes from `RuleRegistry::default_registry()`.
#[pyfunction]
fn valid_rule_codes() -> Vec<String> {
    RuleRegistry::default_registry()
        .codes()
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// Returns all accepted provider identifiers for CLI/Python parity.
#[pyfunction]
fn valid_providers() -> Vec<String> {
    VALID_PROVIDERS.iter().map(|p| (*p).to_string()).collect()
}

/// Audits one or more trace files/directories in parallel and returns a secret-scrubbed
/// JSON string matching `prefixscope audit --format json`.
#[pyfunction]
#[pyo3(signature = (paths, provider=None, kv_block_size=16))]
fn audit_paths_json(
    py: Python<'_>,
    paths: Vec<String>,
    provider: Option<String>,
    kv_block_size: u64,
) -> PyResult<String> {
    if paths.is_empty() {
        return Err(py_value_err("paths must contain at least one path"));
    }
    if kv_block_size == 0 {
        return Err(py_value_err("kv_block_size must be >= 1"));
    }

    let provider_override = validate_provider_override(provider)?;
    let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();

    py.allow_threads(move || {
        let batch = audit_paths(
            &path_bufs,
            &AuditOptions {
                provider_override,
                kv_block_size: Some(kv_block_size),
            },
        )
        .map_err(|e| py_runtime_err(format!("failed to read trace path(s): {e}")))?;

        let Some(report) = batch.combined_report() else {
            return Err(py_value_err(
                "no parseable LLM turns found in provided path(s)",
            ));
        };

        let opts = RenderOptions {
            trace_path: path_bufs.first().map(|p| normalize_trace_path(p)),
            ..RenderOptions::default()
        };
        Ok(render_json(&report, &opts))
    })
}

/// Evaluates CI regression gate thresholds on recorded trace paths and returns a
/// secret-scrubbed JSON string matching `prefixscope gate --format json`.
#[pyfunction]
#[pyo3(signature = (paths, min_hit_rate=0.80, fail_on=None, max_wasted_usd=None, provider=None, kv_block_size=16))]
fn gate_paths_json(
    py: Python<'_>,
    paths: Vec<String>,
    min_hit_rate: f64,
    fail_on: Option<Vec<String>>,
    max_wasted_usd: Option<f64>,
    provider: Option<String>,
    kv_block_size: u64,
) -> PyResult<String> {
    if paths.is_empty() {
        return Err(py_value_err("paths must contain at least one path"));
    }
    if kv_block_size == 0 {
        return Err(py_value_err("kv_block_size must be >= 1"));
    }
    if !min_hit_rate.is_finite() || !(0.0..=1.0).contains(&min_hit_rate) {
        return Err(py_value_err(format!(
            "min_hit_rate must be a finite number within 0.0..=1.0 (got {min_hit_rate})"
        )));
    }
    if let Some(limit) = max_wasted_usd
        && (!limit.is_finite() || limit < 0.0)
    {
        return Err(py_value_err(format!(
            "max_wasted_usd must be a finite non-negative number (got {limit})"
        )));
    }

    let provider_override = validate_provider_override(provider)?;

    let valid_codes = RuleRegistry::default_registry().codes();
    let mut normalized_fail_on: Vec<String> = Vec::new();
    for raw_code in fail_on.unwrap_or_default() {
        let code = raw_code.trim().to_ascii_uppercase();
        if code.is_empty() {
            continue;
        }
        if !valid_codes.contains(&code.as_str()) {
            return Err(py_value_err(format!(
                "unknown rule code `{code}` in fail_on (valid rule codes: {})",
                valid_codes.join(", ")
            )));
        }
        normalized_fail_on.push(code);
    }

    let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();

    py.allow_threads(move || {
        let batch = audit_paths(
            &path_bufs,
            &AuditOptions {
                provider_override,
                kv_block_size: Some(kv_block_size),
            },
        )
        .map_err(|e| py_runtime_err(format!("failed to read trace path(s): {e}")))?;

        let Some(report) = batch.combined_report() else {
            return Err(py_value_err(
                "no parseable LLM turns found in provided path(s)",
            ));
        };

        let mut reasons: Vec<String> = Vec::new();
        let effective_hit_rate = report
            .overall_actual_hit_rate
            .unwrap_or(report.overall_expected_hit_rate);
        if effective_hit_rate + 1e-9 < min_hit_rate {
            reasons.push(format!(
                "cache hit rate {:.1}% is below --min-hit-rate {:.1}%",
                effective_hit_rate * 100.0,
                min_hit_rate * 100.0
            ));
        }
        if let Some(limit) = max_wasted_usd
            && report.total_wasted_usd > limit + 1e-12
        {
            reasons.push(format!(
                "total wasted USD ${:.4} exceeds --max-wasted-usd ${:.4}",
                report.total_wasted_usd, limit
            ));
        }
        for code in &normalized_fail_on {
            if let Some(&count) = report.findings_by_code.get(code)
                && count > 0
            {
                reasons.push(format!("forbidden rule {code} triggered {count} time(s)"));
            }
        }

        let passed = reasons.is_empty();
        let opts = RenderOptions {
            trace_path: path_bufs.first().map(|p| normalize_trace_path(p)),
            gate_passed: Some(passed),
            gate_reasons: reasons,
            min_hit_rate: Some(min_hit_rate),
            max_wasted_usd,
        };
        Ok(render_json(&report, &opts))
    })
}

/// Generates a standalone zero-CDN HTML Prefix Stability Flamegraph for recorded trace paths.
#[pyfunction]
#[pyo3(signature = (paths, provider=None, kv_block_size=16))]
fn render_report_html(
    py: Python<'_>,
    paths: Vec<String>,
    provider: Option<String>,
    kv_block_size: u64,
) -> PyResult<String> {
    if paths.is_empty() {
        return Err(py_value_err("paths must contain at least one path"));
    }
    if kv_block_size == 0 {
        return Err(py_value_err("kv_block_size must be >= 1"));
    }

    let provider_override = validate_provider_override(provider)?;
    let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();

    py.allow_threads(move || {
        let batch = audit_paths(
            &path_bufs,
            &AuditOptions {
                provider_override,
                kv_block_size: Some(kv_block_size),
            },
        )
        .map_err(|e| py_runtime_err(format!("failed to read trace path(s): {e}")))?;

        let Some(report) = batch.combined_report() else {
            return Err(py_value_err(
                "no parseable LLM turns found in provided path(s)",
            ));
        };

        let opts = RenderOptions {
            trace_path: path_bufs.first().map(|p| normalize_trace_path(p)),
            ..RenderOptions::default()
        };
        Ok(render_html(&report, &opts))
    })
}

/// Renders a standalone HTML Prefix Stability Flamegraph directly from a `SessionReport` JSON string.
#[pyfunction]
#[pyo3(signature = (session_json, trace_path=None))]
fn render_session_html_json(session_json: &str, trace_path: Option<String>) -> PyResult<String> {
    let report: SessionReport = serde_json::from_str(session_json)
        .map_err(|e| py_value_err(format!("invalid SessionReport JSON: {e}")))?;
    let opts = RenderOptions {
        trace_path,
        ..RenderOptions::default()
    };
    Ok(render_html(&report, &opts))
}

/// Canonicalizes tool JSON key order (and optionally tool array order) without modifying
/// message or system prompt text.
#[pyfunction]
#[pyo3(signature = (payload_json, sort_tools=false))]
fn stabilize_json(payload_json: &str, sort_tools: bool) -> PyResult<String> {
    let val: Value = serde_json::from_str(payload_json)
        .map_err(|e| py_value_err(format!("invalid JSON payload: {e}")))?;
    let stabilized = Stabilizer::new(sort_tools).stabilize(&val);
    Ok(preserve_order_json_string(&stabilized))
}

/// Running local HTTP/SSE capture proxy session backed by `prefixscope-proxy`.
#[pyclass]
struct CaptureSession {
    runtime: Option<tokio::runtime::Runtime>,
    handle: Option<ProxyHandle>,
    url: String,
    trace_out: Option<PathBuf>,
}

#[pymethods]
impl CaptureSession {
    #[getter]
    fn url(&self) -> &str {
        &self.url
    }

    #[getter]
    fn trace_out(&self) -> Option<String> {
        self.trace_out.as_ref().map(|p| p.display().to_string())
    }

    /// Snapshots currently observed sessions as a secret-scrubbed combined `SessionReport` JSON
    /// (or `"null"` if no LLM turns have been observed yet).
    fn snapshot_sessions_json(&self, py: Python<'_>) -> PyResult<String> {
        let (Some(handle), Some(runtime)) = (self.handle.as_ref(), self.runtime.as_ref()) else {
            return Err(py_runtime_err("capture session is already stopped"));
        };
        let sessions = py.allow_threads(|| runtime.block_on(handle.snapshot_sessions()));
        Ok(render_combined_or_null(sessions, self.trace_out.as_ref()))
    }

    /// Gracefully stops the proxy, shuts down the Tokio runtime worker threads, flushes traces,
    /// and returns the secret-scrubbed combined `SessionReport` JSON (or `"null"` if zero turns
    /// were observed).
    fn stop(&mut self, py: Python<'_>) -> PyResult<String> {
        let handle = self.handle.take();
        let runtime = self.runtime.take();
        let trace_out = self.trace_out.clone();

        let Some(handle) = handle else {
            if let Some(rt) = runtime {
                py.allow_threads(move || {
                    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
                });
            }
            return Ok("null".to_string());
        };

        py.allow_threads(move || {
            let Some(rt) = runtime else {
                return Err(py_runtime_err("capture session runtime already shut down"));
            };
            let sessions = rt.block_on(handle.snapshot_sessions());
            let shutdown_result = rt.block_on(async {
                tokio::time::timeout(RUNTIME_SHUTDOWN_TIMEOUT, handle.shutdown()).await
            });
            rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);

            match shutdown_result {
                Ok(Ok(())) => Ok(render_combined_or_null(sessions, trace_out.as_ref())),
                Ok(Err(e)) => Err(py_runtime_err(format!("proxy shutdown failed: {e}"))),
                Err(_) => Err(py_runtime_err("proxy shutdown timed out")),
            }
        })
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        let handle = self.handle.take();
        let runtime = self.runtime.take();
        if let Some(rt) = runtime {
            if let Some(handle) = handle {
                rt.block_on(async move {
                    let _ = tokio::time::timeout(RUNTIME_SHUTDOWN_TIMEOUT, handle.shutdown()).await;
                });
            }
            rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
        }
    }
}

fn render_combined_or_null(sessions: Vec<SessionReport>, trace_out: Option<&PathBuf>) -> String {
    let Some(combined) = combine_session_reports(sessions) else {
        return json!(null).to_string();
    };
    let opts = RenderOptions {
        trace_path: trace_out.map(|p| normalize_trace_path(p)),
        ..RenderOptions::default()
    };
    render_json(&combined, &opts)
}

/// Starts a local transparent streaming HTTP/SSE capture proxy and returns a `CaptureSession`.
#[pyfunction]
#[pyo3(signature = (upstream=None, stabilize=false, sort_tools=false, hash_only=false, trace_out=None, host="127.0.0.1", port=0, allow_non_loopback=false, provider=None))]
#[allow(clippy::too_many_arguments)]
fn start_capture_proxy(
    py: Python<'_>,
    upstream: Option<String>,
    stabilize: bool,
    sort_tools: bool,
    hash_only: bool,
    trace_out: Option<String>,
    host: &str,
    port: u16,
    allow_non_loopback: bool,
    provider: Option<String>,
) -> PyResult<CaptureSession> {
    let _ = validate_provider_override(provider)?;

    if !is_loopback_host(host) && !allow_non_loopback {
        return Err(py_value_err(format!(
            "refusing to bind proxy on non-loopback host `{host}` without allow_non_loopback=True"
        )));
    }

    let bind_addr = format_bind_addr(host, port);
    let trace_path = trace_out.map(PathBuf::from);
    let config = ProxyConfig {
        bind_addr,
        upstream_url: upstream,
        stabilize,
        sort_tool_array: sort_tools,
        hash_only,
        trace_out: trace_path.clone(),
    };

    py.allow_threads(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| py_runtime_err(format!("failed to create tokio runtime: {e}")))?;

        let handle = match runtime.block_on(start_proxy(config)) {
            Ok(h) => h,
            Err(e) => {
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
                return Err(py_runtime_err(format!("failed to start proxy: {e}")));
            }
        };

        if !handle.addr().ip().is_loopback() && !allow_non_loopback {
            let addr = handle.addr();
            runtime.block_on(async move {
                let _ = tokio::time::timeout(RUNTIME_SHUTDOWN_TIMEOUT, handle.shutdown()).await;
            });
            runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
            return Err(py_value_err(format!(
                "resolved bind address `{addr}` is non-loopback; pass allow_non_loopback=True to override"
            )));
        }

        let url = handle.url();
        Ok(CaptureSession {
            runtime: Some(runtime),
            handle: Some(handle),
            url,
            trace_out: trace_path,
        })
    })
}

/// Native Rust extension module for `prefixscope`.
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(valid_rule_codes, m)?)?;
    m.add_function(wrap_pyfunction!(valid_providers, m)?)?;
    m.add_function(wrap_pyfunction!(audit_paths_json, m)?)?;
    m.add_function(wrap_pyfunction!(gate_paths_json, m)?)?;
    m.add_function(wrap_pyfunction!(render_report_html, m)?)?;
    m.add_function(wrap_pyfunction!(render_session_html_json, m)?)?;
    m.add_function(wrap_pyfunction!(stabilize_json, m)?)?;
    m.add_function(wrap_pyfunction!(start_capture_proxy, m)?)?;
    m.add_class::<CaptureSession>()?;
    Ok(())
}
