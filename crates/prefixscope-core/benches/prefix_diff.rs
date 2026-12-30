use chrono::{DateTime, Duration};
use criterion::{Criterion, black_box, criterion_group, criterion_main};
use prefixscope_core::{
    BlockAlignment, NormalizedTurn, PrefixDiffEngine, PrefixSegment, PricingTable, SegmentKind,
    canonicalize_tools_sorted, estimate_tokens,
};
use serde_json::{Value, json};

fn sample_turns() -> (NormalizedTurn, NormalizedTurn, NormalizedTurn) {
    let ts0 = DateTime::from_timestamp(1_767_200_000, 0).expect("ts");
    let tools_v1: Value = serde_json::from_str(
        r#"[
            {"name":"read_file","description":"Read file contents","input_schema":{"type":"object","properties":{"path":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}}}},
            {"name":"grep_search","description":"Search across files","input_schema":{"type":"object","properties":{"pattern":{"type":"string"},"glob":{"type":"string"}}}},
            {"name":"run_command","description":"Run shell command","input_schema":{"type":"object","properties":{"cmd":{"type":"string"},"timeout":{"type":"integer"}}}}
        ]"#,
    )
    .expect("tools_v1");
    let tools_v2: Value = serde_json::from_str(
        r#"[
            {"name":"read_file","description":"Read file contents","input_schema":{"type":"object","properties":{"limit":{"type":"integer"},"offset":{"type":"integer"},"path":{"type":"string"}}}},
            {"name":"grep_search","description":"Search across files","input_schema":{"type":"object","properties":{"glob":{"type":"string"},"pattern":{"type":"string"}}}},
            {"name":"run_command","description":"Run shell command","input_schema":{"type":"object","properties":{"timeout":{"type":"integer"},"cmd":{"type":"string"}}}}
        ]"#,
    )
    .expect("tools_v2");

    let system_prompt = "You are a disciplined Rust systems engineer auditing KV-cache stability across multi-turn agent trajectories. ".repeat(120);

    let t0 = NormalizedTurn {
        turn_index: 0,
        session_id: "bench".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        timestamp: ts0,
        segments: vec![
            PrefixSegment::from_value(SegmentKind::Tools, "$.tools", tools_v1.clone()),
            PrefixSegment::from_value(SegmentKind::System, "$.system", json!(system_prompt)),
            PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.messages",
                json!([{"role": "user", "content": "Inspect workspace crates"}]),
            ),
        ],
        cache_breakpoints: Vec::new(),
        ttl_seconds: Some(300),
        usage: None,
        raw_request: None,
        partial_prefix: false,
        source_file: None,
        source_line: None,
    };

    let t1_healthy = NormalizedTurn {
        turn_index: 1,
        timestamp: ts0 + Duration::seconds(15),
        segments: vec![
            PrefixSegment::from_value(SegmentKind::Tools, "$.tools", tools_v1),
            PrefixSegment::from_value(SegmentKind::System, "$.system", json!(system_prompt)),
            PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.messages",
                json!([
                    {"role": "user", "content": "Inspect workspace crates"},
                    {"role": "assistant", "content": "All 7 crates verified."},
                    {"role": "user", "content": "Now run benchmarks."}
                ]),
            ),
        ],
        ..t0.clone()
    };

    let t2_busted = NormalizedTurn {
        turn_index: 2,
        timestamp: ts0 + Duration::seconds(30),
        segments: vec![
            PrefixSegment::from_value(SegmentKind::Tools, "$.tools", tools_v2),
            PrefixSegment::from_value(SegmentKind::System, "$.system", json!(system_prompt)),
            PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.messages",
                json!([
                    {"role": "user", "content": "Inspect workspace crates"},
                    {"role": "assistant", "content": "All 7 crates verified."},
                    {"role": "user", "content": "Now run benchmarks."}
                ]),
            ),
        ],
        ..t0.clone()
    };

    (t0, t1_healthy, t2_busted)
}

fn bench_prefix_diff(c: &mut Criterion) {
    let (t0, t1_healthy, t2_busted) = sample_turns();
    let align = BlockAlignment {
        min_cacheable_tokens: 1024,
        block_step_tokens: 128,
        max_breakpoints: None,
        uses_explicit_breakpoints: false,
    };
    let pricing = PricingTable::builtin().lookup("openai", "gpt-4o");

    c.bench_function("prefix_diff_healthy_append", |b| {
        b.iter(|| {
            PrefixDiffEngine::compare_turns(
                black_box(Some(&t0)),
                black_box(&t1_healthy),
                black_box(&align),
                black_box(&pricing),
            )
        });
    });

    c.bench_function("prefix_diff_tool_key_drift_bust", |b| {
        b.iter(|| {
            PrefixDiffEngine::compare_turns(
                black_box(Some(&t1_healthy)),
                black_box(&t2_busted),
                black_box(&align),
                black_box(&pricing),
            )
        });
    });

    let sample_text =
        "pub fn estimate_tokens(text: &str) -> u64 { /* calibrated pure rust */ }\n".repeat(80);
    c.bench_function("estimate_tokens_5kb", |b| {
        b.iter(|| estimate_tokens(black_box(&sample_text)));
    });

    let raw_req = json!({
        "tools": [
            {"name": "zeta", "input_schema": {"properties": {"b": {"type": "string"}, "a": {"type": "integer"}}, "type": "object"}},
            {"name": "alpha", "input_schema": {"properties": {"y": {"type": "boolean"}, "x": {"type": "string"}}, "type": "object"}, "cache_control": {"type": "ephemeral"}}
        ],
        "messages": [{"role": "user", "content": "hi"}]
    });
    c.bench_function("canonicalize_tools_sorted", |b| {
        b.iter(|| canonicalize_tools_sorted(black_box(&raw_req)));
    });
}

criterion_group!(benches, bench_prefix_diff);
criterion_main!(benches);
