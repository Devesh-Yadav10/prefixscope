use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::post;
use bytes::Bytes;
use chrono::{Duration, TimeZone, Utc};
use prefixscope_core::{CacheUsage, PrefixSegment, SegmentKind};
use prefixscope_harnesses::{AuditOptions, RawTraceRecord, SCHEMA_VERSION, audit_paths};
use prefixscope_proxy::{ProxyConfig, start_proxy};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::iter as stream_iter;

/// Executes honest local performance benchmarks covering:
/// 1. Full-request JSON parsing + segment extraction + recursive diff + all 8 rules (including cache busts)
/// 2. Hash-only pre-segmented fast path (including per-item hash diffs)
/// 3. Local loopback streaming SSE proxy overhead (p50 / p95)
pub async fn run_bench(size_mb: usize) -> Result<(), String> {
    let target_mb = size_mb.max(1);
    println!("==============================================================================");
    println!(" prefixscope Local Performance Benchmark (Honest Full + Hash-Only + Proxy)");
    println!("==============================================================================");

    // [1/3] Full-request JSON parsing + prefix diff + all 8 rules (with real PS001/PS002/PS005 busts).
    let (full_path, full_bytes, full_lines) = generate_full_request_bench_jsonl(target_mb)?;
    let full_mb = full_bytes as f64 / (1024.0 * 1024.0);
    let (full_runs, full_sessions, full_turns, full_findings) = measure_audit_file(&full_path)?;
    let _ = fs::remove_file(&full_path);

    let full_median_ms = full_runs[full_runs.len() / 2];
    let full_mb_per_sec = full_mb / (full_median_ms / 1000.0).max(1e-9);
    let full_est_100mb_ms = full_median_ms * (100.0 / full_mb);

    println!(" [1/3] Offline Parallel Audit: Full-Request JSON + Diff + 8 Rules (w/ busts)");
    println!(
        "   Payload Size     : {:.2} MiB ({} lines, {} sessions, {} turns, {} findings)",
        full_mb, full_lines, full_sessions, full_turns, full_findings
    );
    println!(
        "   Median Elapsed   : {:.2} ms (runs: {:.2} / {:.2} / {:.2} ms)",
        full_median_ms, full_runs[0], full_runs[1], full_runs[2]
    );
    println!("   Throughput       : {:.1} MiB/s", full_mb_per_sec);
    println!(
        "   Linear 100MiB Est: {:.2} ms (extrapolated from {:.2} MiB)",
        full_est_100mb_ms, full_mb
    );
    println!("------------------------------------------------------------------------------");

    // [2/3] Hash-only fast path (pre-segmented traces with per-item hashes & mixed busts).
    let (hash_path, hash_bytes, hash_lines) = generate_hash_only_bench_jsonl(target_mb)?;
    let hash_mb = hash_bytes as f64 / (1024.0 * 1024.0);
    let (hash_runs, hash_sessions, hash_turns, hash_findings) = measure_audit_file(&hash_path)?;
    let _ = fs::remove_file(&hash_path);

    let hash_median_ms = hash_runs[hash_runs.len() / 2];
    let hash_mb_per_sec = hash_mb / (hash_median_ms / 1000.0).max(1e-9);
    let hash_est_100mb_ms = hash_median_ms * (100.0 / hash_mb);

    println!(" [2/3] Offline Parallel Audit: Hash-Only Fast Path (pre-segmented + item_hashes)");
    println!(
        "   Payload Size     : {:.2} MiB ({} lines, {} sessions, {} turns, {} findings)",
        hash_mb, hash_lines, hash_sessions, hash_turns, hash_findings
    );
    println!(
        "   Median Elapsed   : {:.2} ms (runs: {:.2} / {:.2} / {:.2} ms)",
        hash_median_ms, hash_runs[0], hash_runs[1], hash_runs[2]
    );
    println!("   Throughput       : {:.1} MiB/s", hash_mb_per_sec);
    println!(
        "   Linear 100MiB Est: {:.2} ms (extrapolated from {:.2} MiB)",
        hash_est_100mb_ms, hash_mb
    );
    println!("------------------------------------------------------------------------------");

    // [3/3] Local loopback streaming SSE proxy overhead benchmark.
    let (mock_url, mock_shutdown) = start_mock_sse_upstream().await?;
    let proxy = start_proxy(ProxyConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        upstream_url: Some(mock_url.clone()),
        stabilize: false,
        sort_tool_array: false,
        hash_only: true,
        trace_out: None,
    })
    .await
    .map_err(|e| format!("failed to start bench proxy: {e}"))?;

    let client = reqwest::Client::builder()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(8)
        .build()
        .map_err(|e| format!("failed to build bench client: {e}"))?;

    let payload = json!({
        "model": "claude-sonnet-4-5",
        "stream": true,
        "tools": [
            {
                "name": "read_file",
                "description": "Read a workspace file by relative path",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "max_lines": {"type": "integer"}
                    }
                }
            }
        ],
        "system": [
            {
                "type": "text",
                "text": "You are a deterministic coding agent with stable prompt caching.",
                "cache_control": {"type": "ephemeral"}
            }
        ],
        "messages": [
            {"role": "user", "content": "Inspect Cargo.toml and summarize workspace crates."}
        ]
    });
    let payload_bytes = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());

    let direct_endpoint = format!("{mock_url}/v1/messages");
    let proxy_endpoint = format!("{}/v1/messages", proxy.url());

    // Warmup both direct and proxied paths.
    for _ in 0..8 {
        send_once(&client, &direct_endpoint, &payload_bytes).await?;
        send_once(&client, &proxy_endpoint, &payload_bytes).await?;
    }

    let iterations = 60usize;
    let mut direct_us = Vec::with_capacity(iterations);
    let mut proxied_us = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let d0 = Instant::now();
        send_once(&client, &direct_endpoint, &payload_bytes).await?;
        direct_us.push(d0.elapsed().as_micros() as u64);

        let p0 = Instant::now();
        send_once(&client, &proxy_endpoint, &payload_bytes).await?;
        proxied_us.push(p0.elapsed().as_micros() as u64);
    }

    let internal_us = proxy.overhead_micros().await;
    let measured_internal: Vec<u64> = if internal_us.len() > 8 {
        internal_us[8..].to_vec()
    } else {
        internal_us
    };

    proxy
        .shutdown()
        .await
        .map_err(|e| format!("proxy shutdown error: {e}"))?;
    let _ = mock_shutdown.send(());

    let direct_p50 = percentile_u64(&direct_us, 0.50) as f64 / 1000.0;
    let direct_p95 = percentile_u64(&direct_us, 0.95) as f64 / 1000.0;
    let proxied_p50 = percentile_u64(&proxied_us, 0.50) as f64 / 1000.0;
    let proxied_p95 = percentile_u64(&proxied_us, 0.95) as f64 / 1000.0;
    let delta_p50 = (proxied_p50 - direct_p50).max(0.0);
    let delta_p95 = (proxied_p95 - direct_p95).max(0.0);
    let internal_p50 = percentile_u64(&measured_internal, 0.50) as f64 / 1000.0;
    let internal_p95 = percentile_u64(&measured_internal, 0.95) as f64 / 1000.0;

    println!(" [3/3] Local Loopback Streaming SSE Proxy ({iterations} iterations)");
    println!(
        "   Direct Mock SSE  : p50 = {:.3} ms   p95 = {:.3} ms",
        direct_p50, direct_p95
    );
    println!(
        "   Through Proxy    : p50 = {:.3} ms   p95 = {:.3} ms",
        proxied_p50, proxied_p95
    );
    println!(
        "   E2E Delta Overhd : p50 = {:.3} ms   p95 = {:.3} ms",
        delta_p50, delta_p95
    );
    println!(
        "   Proxy Proc Time  : p50 = {:.3} ms   p95 = {:.3} ms (target < 2.000 ms)",
        internal_p50, internal_p95
    );
    println!("==============================================================================");

    Ok(())
}

fn measure_audit_file(path: &PathBuf) -> Result<(Vec<f64>, usize, usize, usize), String> {
    // Warm OS page cache once so we measure steady-state parser + diff + rule engine speed.
    let _ = audit_paths(std::slice::from_ref(path), &AuditOptions::default());

    let mut run_ms: Vec<f64> = Vec::with_capacity(3);
    let mut sessions_count = 0usize;
    let mut total_turns = 0usize;
    let mut total_findings = 0usize;
    for _ in 0..3 {
        let t0 = Instant::now();
        let res = audit_paths(std::slice::from_ref(path), &AuditOptions::default())
            .map_err(|e| format!("audit benchmark failed: {e}"))?;
        run_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        sessions_count = res.sessions.len();
        total_turns = res.sessions.iter().map(|s| s.total_turns).sum();
        total_findings = res
            .sessions
            .iter()
            .flat_map(|s| s.findings_by_code.values())
            .sum();
    }
    run_ms.sort_by(f64::total_cmp);
    Ok((run_ms, sessions_count, total_turns, total_findings))
}

async fn send_once(client: &reqwest::Client, url: &str, body: &Bytes) -> Result<(), String> {
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header("x-api-key", "sk-ant-bench-dummy")
        .body(body.clone())
        .send()
        .await
        .map_err(|e| format!("bench request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("unexpected bench status: {}", resp.status()));
    }
    let _bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("bench body read failed: {e}"))?;
    Ok(())
}

async fn start_mock_sse_upstream() -> Result<(String, oneshot::Sender<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("mock upstream bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("mock local_addr failed: {e}"))?;

    let app = Router::new().route("/v1/messages", post(mock_sse_handler));
    let (tx, rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });

    Ok((format!("http://{addr}"), tx))
}

async fn mock_sse_handler() -> Response {
    let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
        Ok(Bytes::from_static(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_bench\",\"usage\":{\"input_tokens\":64,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":1408,\"output_tokens\":1}}}\n\n",
        )),
        Ok(Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"All workspace crates verified.\"}}\n\n",
        )),
        Ok(Bytes::from_static(
            b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":18}}\n\n",
        )),
    ];

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream_iter(chunks)))
        .expect("valid mock sse response")
}

fn create_temp_bench_file(tag: &str) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let filename = format!("prefixscope-bench-{tag}-{pid}.jsonl");
    let preferred = std::env::temp_dir().join(&filename);
    match File::create(&preferred) {
        Ok(file) => {
            drop(file);
            Ok(preferred)
        }
        Err(_) => Ok(std::env::current_dir()
            .map_err(|e| format!("failed to resolve cwd: {e}"))?
            .join(format!(".{filename}"))),
    }
}

/// Generates realistic full-request JSONL traces (with raw `request` JSON payloads and NO
/// pre-computed `segments`) including real PS002 tool key drift, PS001 volatile timestamp busts,
/// and PS005 historical message mutations so full JSON parsing, tokenization, recursive diffing,
/// and all 8 rules run end-to-end.
fn generate_full_request_bench_jsonl(target_mb: usize) -> Result<(PathBuf, usize, usize), String> {
    let path = create_temp_bench_file("full")?;
    let file = File::create(&path).map_err(|e| format!("failed to create bench file: {e}"))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, file);

    let target_bytes = target_mb * 1024 * 1024;
    let base_ts = Utc.timestamp_opt(1_767_200_000, 0).single().unwrap();

    let tools_a: Value = serde_json::from_str(
        r#"[
            {"name":"read_file","description":"Read file from repo","input_schema":{"type":"object","properties":{"path":{"type":"string"},"limit":{"type":"integer"}}}},
            {"name":"grep_code","description":"Search source code","input_schema":{"type":"object","properties":{"pattern":{"type":"string"},"glob":{"type":"string"}}}}
        ]"#,
    )
    .expect("tools_a");
    let tools_b: Value = serde_json::from_str(
        r#"[
            {"name":"read_file","description":"Read file from repo","input_schema":{"type":"object","properties":{"limit":{"type":"integer"},"path":{"type":"string"}}}},
            {"name":"grep_code","description":"Search source code","input_schema":{"type":"object","properties":{"glob":{"type":"string"},"pattern":{"type":"string"}}}}
        ]"#,
    )
    .expect("tools_b");

    let stable_sys =
        "You are an autonomous Rust engineering agent auditing KV-cache stability across turns. "
            .repeat(80);

    // 6-turn realistic trajectory per session:
    // T0: cold start
    // T1: healthy append
    // T2: PS002 tool key-order drift
    // T3: PS001 volatile clock timestamp in system prompt
    // T4: PS005 historical message mutation
    // T5: healthy recovery append
    let turn_requests = [
        json!({
            "model": "claude-sonnet-4-5",
            "tools": tools_a,
            "system": [{"type": "text", "text": format!("Clock: 2026-12-30T09:00:00Z\n{stable_sys}"), "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": "Inspect prefix diff engine."}]
        }),
        json!({
            "model": "claude-sonnet-4-5",
            "tools": tools_a,
            "system": [{"type": "text", "text": format!("Clock: 2026-12-30T09:00:00Z\n{stable_sys}"), "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Inspect prefix diff engine."},
                {"role": "assistant", "content": "Diff engine verified."},
                {"role": "user", "content": "Check tool schema stability."}
            ]
        }),
        json!({
            "model": "claude-sonnet-4-5",
            "tools": tools_b,
            "system": [{"type": "text", "text": format!("Clock: 2026-12-30T09:00:00Z\n{stable_sys}"), "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Inspect prefix diff engine."},
                {"role": "assistant", "content": "Diff engine verified."},
                {"role": "user", "content": "Check tool schema stability."},
                {"role": "assistant", "content": "Running check."},
                {"role": "user", "content": "Any drift?"}
            ]
        }),
        json!({
            "model": "claude-sonnet-4-5",
            "tools": tools_b,
            "system": [{"type": "text", "text": format!("Clock: 2026-12-30T09:00:35Z\n{stable_sys}"), "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Inspect prefix diff engine."},
                {"role": "assistant", "content": "Diff engine verified."},
                {"role": "user", "content": "Check tool schema stability."},
                {"role": "assistant", "content": "Running check."},
                {"role": "user", "content": "Any drift?"},
                {"role": "assistant", "content": "Found PS002."},
                {"role": "user", "content": "Continue audit."}
            ]
        }),
        json!({
            "model": "claude-sonnet-4-5",
            "tools": tools_b,
            "system": [{"type": "text", "text": format!("Clock: 2026-12-30T09:00:35Z\n{stable_sys}"), "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Inspect prefix diff engine (EDITED IN PLACE)."},
                {"role": "assistant", "content": "Diff engine verified."},
                {"role": "user", "content": "Check tool schema stability."},
                {"role": "assistant", "content": "Running check."},
                {"role": "user", "content": "Any drift?"},
                {"role": "assistant", "content": "Found PS002."},
                {"role": "user", "content": "Continue audit."},
                {"role": "assistant", "content": "Found PS001."},
                {"role": "user", "content": "Check history."}
            ]
        }),
        json!({
            "model": "claude-sonnet-4-5",
            "tools": tools_b,
            "system": [{"type": "text", "text": format!("Clock: 2026-12-30T09:00:35Z\n{stable_sys}"), "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Inspect prefix diff engine (EDITED IN PLACE)."},
                {"role": "assistant", "content": "Diff engine verified."},
                {"role": "user", "content": "Check tool schema stability."},
                {"role": "assistant", "content": "Running check."},
                {"role": "user", "content": "Any drift?"},
                {"role": "assistant", "content": "Found PS002."},
                {"role": "user", "content": "Continue audit."},
                {"role": "assistant", "content": "Found PS001."},
                {"role": "user", "content": "Check history."},
                {"role": "assistant", "content": "Found PS005."},
                {"role": "user", "content": "Summary complete."}
            ]
        }),
    ];

    let mut template_lines: Vec<String> = Vec::with_capacity(turn_requests.len());
    for (t, req) in turn_requests.into_iter().enumerate() {
        let rec = RawTraceRecord {
            schema: SCHEMA_VERSION.to_string(),
            session_id: "__SID__".to_string(),
            turn_index: t,
            timestamp: base_ts + Duration::seconds((t as i64) * 12),
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4-5".to_string(),
            path: Some("/v1/messages".to_string()),
            headers: BTreeMap::new(),
            request: Some(req),
            segments: Vec::new(),
            cache_breakpoints: Vec::new(),
            ttl_seconds: Some(300),
            usage: Some(CacheUsage {
                total_input_tokens: 1800 + (t as u64) * 80,
                cache_read_tokens: if matches!(t, 1 | 5) { 1500 } else { 0 },
                cache_write_tokens: if matches!(t, 0 | 2 | 3 | 4) { 1500 } else { 0 },
                output_tokens: 64,
            }),
            hash_only: false,
            stabilized: false,
            stabilized_diff_eliminated: None,
            raw_divergence_path: None,
            proxy_overhead_us: None,
        };
        let line =
            serde_json::to_string(&rec).map_err(|e| format!("bench serialize error: {e}"))?;
        template_lines.push(line);
    }

    let (written, line_count) =
        write_templates_to_target(&mut writer, &template_lines, target_bytes)?;
    Ok((path, written, line_count))
}

fn generate_hash_only_bench_jsonl(target_mb: usize) -> Result<(PathBuf, usize, usize), String> {
    let path = create_temp_bench_file("hashonly")?;
    let file = File::create(&path).map_err(|e| format!("failed to create bench file: {e}"))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, file);

    let target_bytes = target_mb * 1024 * 1024;
    let base_ts = Utc.timestamp_opt(1_767_200_000, 0).single().unwrap();

    let tools_seg = PrefixSegment::from_value(
        SegmentKind::Tools,
        "$.tools",
        json!([{"name": "read_file", "input_schema": {"type": "object"}}]),
    );
    let sys_seg = PrefixSegment::from_value(
        SegmentKind::System,
        "$.system",
        json!("You are a deterministic coding agent for workspace telemetry benchmarking."),
    );

    let mut template_lines: Vec<String> = Vec::with_capacity(10);
    let mut running_msgs: Vec<Value> = Vec::new();
    for t in 0..10usize {
        if t == 5 {
            // Inject one real hash-only PS005 mutation on message 0 so hash-only diff + rules run too.
            running_msgs[0] = json!({"role": "user", "content": "Turn 0 MUTATED in place"});
        }
        running_msgs.push(json!({"role": "user", "content": format!("Turn {t} benchmark step.")}));
        let msg_seg = PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.messages",
            Value::Array(running_msgs.clone()),
        );
        let rec = RawTraceRecord {
            schema: SCHEMA_VERSION.to_string(),
            session_id: "__SID__".to_string(),
            turn_index: t,
            timestamp: base_ts + Duration::seconds((t as i64) * 10),
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            path: Some("/v1/chat/completions".to_string()),
            headers: BTreeMap::new(),
            request: None,
            segments: vec![
                PrefixSegment {
                    kind: SegmentKind::Tools,
                    json_path: "$.tools".to_string(),
                    value: serde_json::Value::Null,
                    canonical_bytes: String::new(),
                    token_count: 1024,
                    sha256: tools_seg.sha256.clone(),
                    item_hashes: tools_seg.item_hashes.clone(),
                    array_index_offset: 0,
                },
                PrefixSegment {
                    kind: SegmentKind::System,
                    json_path: "$.system".to_string(),
                    value: serde_json::Value::Null,
                    canonical_bytes: String::new(),
                    token_count: 512,
                    sha256: sys_seg.sha256.clone(),
                    item_hashes: Vec::new(),
                    array_index_offset: 0,
                },
                PrefixSegment {
                    kind: SegmentKind::Messages,
                    json_path: "$.messages".to_string(),
                    value: serde_json::Value::Null,
                    canonical_bytes: String::new(),
                    token_count: 128 + (t as u64) * 64,
                    sha256: msg_seg.sha256.clone(),
                    item_hashes: msg_seg.item_hashes.clone(),
                    array_index_offset: 1,
                },
            ],
            cache_breakpoints: Vec::new(),
            ttl_seconds: Some(300),
            usage: Some(CacheUsage {
                total_input_tokens: 1664 + (t as u64) * 64,
                cache_read_tokens: if t == 0 || t == 5 { 0 } else { 1536 },
                cache_write_tokens: 0,
                output_tokens: 48,
            }),
            hash_only: true,
            stabilized: false,
            stabilized_diff_eliminated: None,
            raw_divergence_path: None,
            proxy_overhead_us: Some(420),
        };
        let line =
            serde_json::to_string(&rec).map_err(|e| format!("bench serialize error: {e}"))?;
        template_lines.push(line);
    }

    let (written, line_count) =
        write_templates_to_target(&mut writer, &template_lines, target_bytes)?;
    Ok((path, written, line_count))
}

fn write_templates_to_target(
    writer: &mut BufWriter<File>,
    template_lines: &[String],
    target_bytes: usize,
) -> Result<(usize, usize), String> {
    let mut written = 0usize;
    let mut line_count = 0usize;
    let mut sess_idx = 0usize;

    while written < target_bytes {
        let sid = format!("bench-sess-{sess_idx:05}");
        for tmpl in template_lines {
            let line = tmpl.replace("__SID__", &sid);
            writer
                .write_all(line.as_bytes())
                .map_err(|e| format!("bench write error: {e}"))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("bench write newline error: {e}"))?;
            written += line.len() + 1;
            line_count += 1;
            if written >= target_bytes {
                break;
            }
        }
        sess_idx += 1;
    }
    writer
        .flush()
        .map_err(|e| format!("bench flush error: {e}"))?;
    Ok((written, line_count))
}

fn percentile_u64(samples: &[u64], p: f64) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
