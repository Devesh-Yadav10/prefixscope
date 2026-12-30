mod bench;

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use prefixscope_core::PrefixDiffEngine;
use prefixscope_harnesses::{AdapterRegistry, AuditOptions, audit_paths};
use prefixscope_providers::ProviderRegistry;
use prefixscope_proxy::{ProxyConfig, start_proxy};
use prefixscope_report::{
    RenderOptions, ReportFormat, normalize_trace_path, render_html, render_report,
};
use prefixscope_rules::RuleRegistry;

#[derive(Debug, Parser)]
#[command(
    name = "prefixscope",
    version,
    about = "Wireshark, flamegraph, and CI regression gate for LLM prompt KV-cache"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Sarif,
    Markdown,
}

impl From<OutputFormat> for ReportFormat {
    fn from(value: OutputFormat) -> Self {
        match value {
            OutputFormat::Terminal => Self::Terminal,
            OutputFormat::Json => Self::Json,
            OutputFormat::Sarif => Self::Sarif,
            OutputFormat::Markdown => Self::Markdown,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProviderArg {
    Auto,
    Anthropic,
    Openai,
    Gemini,
    #[value(alias = "sglang")]
    Vllm,
}

impl ProviderArg {
    fn as_override(self) -> Option<String> {
        match self {
            Self::Auto => None,
            Self::Anthropic => Some("anthropic".to_string()),
            Self::Openai => Some("openai".to_string()),
            Self::Gemini => Some("gemini".to_string()),
            Self::Vllm => Some("vllm".to_string()),
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the transparent streaming HTTP/SSE KV-cache inspection proxy.
    Proxy {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8787)]
        port: u16,
        #[arg(long)]
        allow_non_loopback: bool,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        stabilize: bool,
        #[arg(long)]
        sort_tools: bool,
        #[arg(long)]
        hash_only: bool,
    },
    /// Audit recorded JSONL/JSON session traces offline in parallel.
    Audit {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
        #[arg(long, value_enum, default_value_t = ProviderArg::Auto)]
        provider: ProviderArg,
        #[arg(long, default_value_t = 16)]
        kv_block_size: u64,
    },
    /// Enforce CI regression thresholds on recorded traces (exit 0 = pass, 1 = fail, 2 = error).
    Gate {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 0.80)]
        min_hit_rate: f64,
        #[arg(long)]
        max_wasted_usd: Option<f64>,
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
        #[arg(long, value_enum, default_value_t = ProviderArg::Auto)]
        provider: ProviderArg,
        #[arg(long, default_value_t = 16)]
        kv_block_size: u64,
    },
    /// Generate a standalone zero-CDN HTML Prefix Stability Flamegraph report.
    Report {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, default_value = "report.html")]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = ProviderArg::Auto)]
        provider: ProviderArg,
        #[arg(long, default_value_t = 16)]
        kv_block_size: u64,
    },
    /// Run real local performance benchmarks (full-request audit, hash-only audit, and loopback proxy).
    Bench {
        #[arg(long, default_value_t = 25)]
        size_mb: usize,
    },
    /// Print registered providers, rules, adapters, and default proxy config.
    Info {
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
    },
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Proxy {
            host,
            port,
            allow_non_loopback,
            upstream,
            out,
            stabilize,
            sort_tools,
            hash_only,
        } => {
            if !is_loopback_host(&host) && !allow_non_loopback {
                eprintln!(
                    "error: refusing to bind proxy on non-loopback host `{host}` without --allow-non-loopback. \
Binding outside localhost can expose LLM traffic and credentials to the network. \
Use `--host 127.0.0.1` or explicitly pass `--allow-non-loopback`."
                );
                return ExitCode::from(2);
            }

            let bind_addr = format_bind_addr(&host, port);
            let config = ProxyConfig {
                bind_addr: bind_addr.clone(),
                upstream_url: upstream.clone(),
                stabilize,
                sort_tool_array: sort_tools,
                hash_only,
                trace_out: out.clone(),
            };

            let handle = match start_proxy(config).await {
                Ok(h) => h,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };

            if !handle.addr().ip().is_loopback() {
                if !allow_non_loopback {
                    eprintln!(
                        "error: resolved bind address `{}` is non-loopback; pass --allow-non-loopback to permit non-loopback binding.",
                        handle.addr()
                    );
                    let _ = handle.shutdown().await;
                    return ExitCode::from(2);
                }
                eprintln!(
                    "warning: proxy is bound to non-loopback address `{}` (--allow-non-loopback enabled); restrict network exposure carefully.",
                    handle.addr()
                );
            }

            println!("prefixscope proxy listening on {}", handle.url());
            println!(
                "  upstream : {}",
                upstream
                    .as_deref()
                    .unwrap_or("auto-route (Anthropic/OpenAI/Gemini)")
            );
            println!("  stabilize: {stabilize} (sort_tools={sort_tools})");
            println!("  hash_only: {hash_only}");
            if let Some(ref trace_path) = out {
                println!("  trace_out: {}", trace_path.display());
            }
            println!("Press Ctrl+C to stop and print session summary.");

            if let Err(err) = tokio::signal::ctrl_c().await {
                eprintln!("error waiting for Ctrl+C: {err}");
                return ExitCode::from(2);
            }

            let sessions = handle.snapshot_sessions().await;
            if let Err(err) = handle.shutdown().await {
                eprintln!("warning: proxy shutdown error: {err}");
            }

            if sessions.is_empty() {
                println!("No LLM turns were observed before shutdown.");
            } else {
                for sess in &sessions {
                    println!(
                        "{}",
                        render_report(sess, ReportFormat::Terminal, &RenderOptions::default())
                    );
                }
            }
            ExitCode::SUCCESS
        }

        Command::Audit {
            paths,
            format,
            provider,
            kv_block_size,
        } => {
            if kv_block_size == 0 {
                eprintln!("error: --kv-block-size must be >= 1");
                return ExitCode::from(2);
            }

            let batch = match audit_paths(
                &paths,
                &AuditOptions {
                    provider_override: provider.as_override(),
                    kv_block_size: Some(kv_block_size),
                },
            ) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: failed to read trace path(s): {err}");
                    return ExitCode::from(2);
                }
            };

            if !batch.warnings.is_empty() {
                eprintln!(
                    "warning: skipped {} malformed or unrecognized line(s) across {} file(s)",
                    batch.warnings.len(),
                    batch.total_files
                );
            }

            let Some(report) = batch.combined_report() else {
                eprintln!("error: no parseable LLM turns found in provided path(s)");
                return ExitCode::from(2);
            };

            let trace_label = paths.first().map(|p| normalize_trace_path(p));
            let opts = RenderOptions {
                trace_path: trace_label,
                ..RenderOptions::default()
            };
            println!("{}", render_report(&report, format.into(), &opts));
            ExitCode::SUCCESS
        }

        Command::Gate {
            paths,
            min_hit_rate,
            max_wasted_usd,
            fail_on,
            format,
            provider,
            kv_block_size,
        } => {
            if kv_block_size == 0 {
                eprintln!("error: --kv-block-size must be >= 1");
                return ExitCode::from(2);
            }
            if !min_hit_rate.is_finite() || !(0.0..=1.0).contains(&min_hit_rate) {
                eprintln!(
                    "error: --min-hit-rate must be a finite number within 0.0..=1.0 (got {min_hit_rate})"
                );
                return ExitCode::from(2);
            }
            if let Some(limit) = max_wasted_usd
                && (!limit.is_finite() || limit < 0.0)
            {
                eprintln!(
                    "error: --max-wasted-usd must be a finite non-negative number (got {limit})"
                );
                return ExitCode::from(2);
            }

            let valid_codes = RuleRegistry::default_registry().codes();
            let mut normalized_fail_on: Vec<String> = Vec::new();
            for raw_code in &fail_on {
                let code = raw_code.trim().to_ascii_uppercase();
                if code.is_empty() {
                    continue;
                }
                if !valid_codes.contains(&code.as_str()) {
                    eprintln!(
                        "error: unknown rule code `{code}` in --fail-on (valid rule codes: {})",
                        valid_codes.join(", ")
                    );
                    return ExitCode::from(2);
                }
                normalized_fail_on.push(code);
            }

            let batch = match audit_paths(
                &paths,
                &AuditOptions {
                    provider_override: provider.as_override(),
                    kv_block_size: Some(kv_block_size),
                },
            ) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: failed to read trace path(s): {err}");
                    return ExitCode::from(2);
                }
            };

            if !batch.warnings.is_empty() {
                eprintln!(
                    "warning: skipped {} malformed or unrecognized line(s)",
                    batch.warnings.len()
                );
            }

            let Some(report) = batch.combined_report() else {
                eprintln!("error: no parseable LLM turns found in provided path(s)");
                return ExitCode::from(2);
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
                trace_path: paths.first().map(|p| normalize_trace_path(p)),
                gate_passed: Some(passed),
                gate_reasons: reasons,
                min_hit_rate: Some(min_hit_rate),
                max_wasted_usd,
            };

            println!("{}", render_report(&report, format.into(), &opts));
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }

        Command::Report {
            paths,
            out,
            provider,
            kv_block_size,
        } => {
            if kv_block_size == 0 {
                eprintln!("error: --kv-block-size must be >= 1");
                return ExitCode::from(2);
            }

            let batch = match audit_paths(
                &paths,
                &AuditOptions {
                    provider_override: provider.as_override(),
                    kv_block_size: Some(kv_block_size),
                },
            ) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: failed to read trace path(s): {err}");
                    return ExitCode::from(2);
                }
            };

            let Some(report) = batch.combined_report() else {
                eprintln!("error: no parseable LLM turns found in provided path(s)");
                return ExitCode::from(2);
            };

            let opts = RenderOptions {
                trace_path: paths.first().map(|p| normalize_trace_path(p)),
                ..RenderOptions::default()
            };
            let html = render_html(&report, &opts);

            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
                && let Err(err) = fs::create_dir_all(parent)
            {
                eprintln!("error: failed to create output directory: {err}");
                return ExitCode::from(2);
            }
            if let Err(err) = fs::write(&out, &html) {
                eprintln!(
                    "error: failed to write HTML report to `{}`: {err}",
                    out.display()
                );
                return ExitCode::from(2);
            }

            println!(
                "Wrote standalone Prefix Stability Flamegraph to {} ({} bytes, {} turns, expected_hit_rate={:.1}%, wasted=${:.4})",
                out.display(),
                html.len(),
                report.total_turns,
                report.overall_expected_hit_rate * 100.0,
                report.total_wasted_usd
            );
            ExitCode::SUCCESS
        }

        Command::Bench { size_mb } => match bench::run_bench(size_mb).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(2)
            }
        },

        Command::Info { format } => {
            let providers = ProviderRegistry::default_registry();
            let rules = RuleRegistry::default_registry();
            let adapters = AdapterRegistry::default_registry();
            let default_proxy = ProxyConfig::default();

            println!("prefixscope {}", env!("CARGO_PKG_VERSION"));
            println!("default_bind: {}", default_proxy.bind_addr);
            println!("providers: {}", providers.ids().join(", "));
            println!("rules: {}", rules.codes().join(", "));
            println!("adapters: {}", adapters.ids().join(", "));
            let empty_summary =
                PrefixDiffEngine::summarize_session("diagnostic", "none", "none", Vec::new());
            println!(
                "{}",
                render_report(&empty_summary, format.into(), &RenderOptions::default())
            );
            ExitCode::SUCCESS
        }
    }
}
