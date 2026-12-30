use chrono::{DateTime, Duration};
use prefixscope_core::{
    BlockAlignment, CacheUsage, NormalizedTurn, PrefixDiffEngine, PrefixSegment, PricingTable,
    RuleFinding, SegmentKind, Severity, canonical_json_string, canonicalize_tools_only,
    canonicalize_tools_sorted, canonicalize_value, estimate_tokens, json_semantically_equal,
    preserve_order_json_string,
};
use serde_json::{Value, json};

fn base_ts() -> DateTime<chrono::Utc> {
    DateTime::from_timestamp(1_767_080_000, 0).expect("valid timestamp")
}

#[test]
fn canonicalization_round_trip_semantic_equivalence_complex_nested() {
    let raw_a = r#"{
        "meta": {"z": null, "a": [true, false, 42, -3.5, {"k2": "v2", "k1": "v1"}]},
        "tools": [
            {"input_schema": {"required": ["path"], "properties": {"encoding": {"type": "string"}, "path": {"type": "string"}}, "type": "object"}, "name": "read_file"},
            {"name": "grep", "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"}}}}
        ],
        "unicode": "Halo 🚀 日本語 \"escaped\"\nline2"
    }"#;
    let raw_b = r#"{
        "unicode": "Halo 🚀 日本語 \"escaped\"\nline2",
        "tools": [
            {"name": "read_file", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "encoding": {"type": "string"}}, "required": ["path"]}},
            {"input_schema": {"properties": {"pattern": {"type": "string"}}, "type": "object"}, "name": "grep"}
        ],
        "meta": {"a": [true, false, 42, -3.5, {"k1": "v1", "k2": "v2"}], "z": null}
    }"#;

    let va: Value = serde_json::from_str(raw_a).expect("json a");
    let vb: Value = serde_json::from_str(raw_b).expect("json b");

    assert_ne!(
        preserve_order_json_string(&va),
        preserve_order_json_string(&vb)
    );
    assert!(json_semantically_equal(&va, &vb));

    let ca = canonicalize_value(&va);
    let cb = canonicalize_value(&vb);
    assert_eq!(
        preserve_order_json_string(&ca),
        preserve_order_json_string(&cb)
    );
    // Idempotence: canonicalizing twice yields identical bytes.
    assert_eq!(
        canonical_json_string(&ca),
        canonical_json_string(&canonicalize_value(&ca))
    );
    // Round-trip re-parse stays semantically identical.
    let reparsed: Value = serde_json::from_str(&canonical_json_string(&ca)).expect("reparse");
    assert!(json_semantically_equal(&va, &reparsed));
}

#[test]
fn canonicalize_tools_only_preserves_message_text_and_key_order_byte_for_byte() {
    let raw = r#"{
        "tools": [{"description": "Run cmd", "name": "bash", "parameters": {"properties": {"timeout": {"type": "number"}, "cmd": {"type": "string"}}, "type": "object"}}],
        "system": "Keep  multiple   spaces\tand\nnewlines\r\nexact 🚀",
        "messages": [
            {"content": "Unsorted object key order in message", "role": "user", "metadata": {"z": 1, "a": 2}}
        ]
    }"#;
    let body: Value = serde_json::from_str(raw).expect("valid json");
    let stabilized = canonicalize_tools_only(&body);

    assert_eq!(
        preserve_order_json_string(&stabilized["system"]),
        preserve_order_json_string(&body["system"])
    );
    assert_eq!(
        preserve_order_json_string(&stabilized["messages"]),
        preserve_order_json_string(&body["messages"])
    );
    assert_ne!(
        preserve_order_json_string(&stabilized["tools"]),
        preserve_order_json_string(&body["tools"])
    );
    assert!(json_semantically_equal(&body, &stabilized));
}

#[test]
fn canonicalize_tools_sorted_handles_gemini_function_declarations() {
    let a: Value = serde_json::from_str(
        r#"{"tools":[{"functionDeclarations":[{"name":"zeta","parameters":{"b":1,"a":2}},{"name":"alpha","parameters":{"a":1}}]}],"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#,
    )
    .expect("json a");
    let b: Value = serde_json::from_str(
        r#"{"tools":[{"functionDeclarations":[{"parameters":{"a":1},"name":"alpha"},{"parameters":{"a":2,"b":1},"name":"zeta"}]}],"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#,
    )
    .expect("json b");

    let sa = canonicalize_tools_sorted(&a);
    let sb = canonicalize_tools_sorted(&b);
    assert_eq!(
        preserve_order_json_string(&sa),
        preserve_order_json_string(&sb)
    );
    assert_eq!(
        preserve_order_json_string(&sa["contents"]),
        preserve_order_json_string(&a["contents"])
    );
}

#[test]
fn diff_exact_json_path_nested_tool_parameter_key_order() {
    let t0_tools: Value = serde_json::from_str(
        r#"[{"name":"read_file","input_schema":{"type":"object","properties":{"path":{"type":"string"},"offset":{"type":"integer"}}}}]"#,
    )
    .expect("t0 tools");
    let t1_tools: Value = serde_json::from_str(
        r#"[{"name":"read_file","input_schema":{"type":"object","properties":{"offset":{"type":"integer"},"path":{"type":"string"}}}}]"#,
    )
    .expect("t1 tools");

    let seg0 = vec![PrefixSegment::from_value(
        SegmentKind::Tools,
        "$.tools",
        t0_tools,
    )];
    let seg1 = vec![PrefixSegment::from_value(
        SegmentKind::Tools,
        "$.tools",
        t1_tools,
    )];

    let diff = PrefixDiffEngine::compare_segments(&seg0, &seg1);
    let div = diff.divergence.expect("expected key-order divergence");
    assert_eq!(div.segment_kind, SegmentKind::Tools);
    assert_eq!(div.json_path, "$.tools[0].input_schema.properties.offset");
    assert!(div.byte_offset > 0);
    assert!(div.before_snippet.contains("path"));
    assert!(div.after_snippet.contains("offset"));
}

#[test]
fn diff_exact_json_path_historical_message_content_block() {
    let s0 = vec![PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([
            {"role": "user", "content": "Run tests"},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "status: pending"}]}
        ]),
    )];
    let s1 = vec![PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([
            {"role": "user", "content": "Run tests"},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "status: completed"}]},
            {"role": "assistant", "content": "Done"}
        ]),
    )];

    let diff = PrefixDiffEngine::compare_segments(&s0, &s1);
    let div = diff
        .divergence
        .expect("expected historical mutation divergence");
    assert_eq!(div.segment_kind, SegmentKind::Messages);
    assert_eq!(div.json_path, "$.messages[1].content[0].content");
    assert!(div.before_snippet.contains("pending"));
    assert!(div.after_snippet.contains("completed"));
}

#[test]
fn diff_multibyte_utf8_divergence_never_panics() {
    let s0 = vec![PrefixSegment::from_value(
        SegmentKind::System,
        "$.system",
        json!("Selamat pagi 🚀🔥🌟 — Bahasa Indonesia & 日本語テスト αβγδ"),
    )];
    let s1 = vec![PrefixSegment::from_value(
        SegmentKind::System,
        "$.system",
        json!("Selamat pagi 🚀🔥💫 — Bahasa Indonesia & 日本語テスト αβγδ"),
    )];

    let diff = PrefixDiffEngine::compare_segments(&s0, &s1);
    let div = diff.divergence.expect("utf8 emoji divergence");
    assert_eq!(div.json_path, "$.system");
    assert!(div.before_snippet.contains('🌟'));
    assert!(div.after_snippet.contains('💫'));
}

#[test]
fn diff_detects_segment_insertion_and_removal() {
    let sys = PrefixSegment::from_value(SegmentKind::System, "$.system", json!("Stable system"));
    let tools = PrefixSegment::from_value(SegmentKind::Tools, "$.tools", json!([{"name": "bash"}]));
    let msgs = PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([{"role": "user", "content": "hi"}]),
    );

    // Turn 0 had [System, Messages], Turn 1 inserted Tools at the front -> immediate divergence at byte 0.
    let inserted = PrefixDiffEngine::compare_segments(
        &[sys.clone(), msgs.clone()],
        &[tools.clone(), sys.clone(), msgs.clone()],
    );
    let div_ins = inserted.divergence.expect("inserted segment divergence");
    assert_eq!(div_ins.segment_kind, SegmentKind::Tools);
    assert_eq!(div_ins.byte_offset, 0);

    // Turn 0 had [Tools, System], Turn 1 removed System -> divergence at missing segment.
    let removed = PrefixDiffEngine::compare_segments(&[tools.clone(), sys], &[tools]);
    let div_rem = removed.divergence.expect("removed segment divergence");
    assert_eq!(div_rem.segment_kind, SegmentKind::System);
    assert_eq!(div_rem.after_snippet, "<removed segment>");
}

#[test]
fn session_report_aggregates_multi_turn_metrics_and_findings() {
    let pricing = PricingTable::builtin().lookup("anthropic", "claude-sonnet-4-5");
    let align = BlockAlignment {
        min_cacheable_tokens: 1024,
        block_step_tokens: 1,
        max_breakpoints: Some(4),
        uses_explicit_breakpoints: false,
    };

    let sys = "stable prefix text ".repeat(700);
    let t0 = NormalizedTurn {
        turn_index: 0,
        session_id: "s-agg".to_string(),
        provider: "anthropic".to_string(),
        model: "claude-sonnet-4-5".to_string(),
        timestamp: base_ts(),
        segments: vec![
            PrefixSegment::from_value(SegmentKind::System, "$.system", json!(sys)),
            PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.messages",
                json!([{"role": "user", "content": "Turn 0"}]),
            ),
        ],
        cache_breakpoints: vec![],
        ttl_seconds: Some(300),
        usage: Some(CacheUsage {
            total_input_tokens: 2150,
            cache_read_tokens: 0,
            cache_write_tokens: 2100,
            output_tokens: 50,
        }),
        raw_request: None,
        partial_prefix: false,
        source_file: None,
        source_line: None,
    };

    let t1 = NormalizedTurn {
        turn_index: 1,
        timestamp: base_ts() + Duration::seconds(20),
        segments: vec![
            PrefixSegment::from_value(SegmentKind::System, "$.system", json!(sys)),
            PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.messages",
                json!([
                    {"role": "user", "content": "Turn 0"},
                    {"role": "assistant", "content": "Ok"},
                    {"role": "user", "content": "Turn 1"}
                ]),
            ),
        ],
        usage: Some(CacheUsage {
            total_input_tokens: 2220,
            cache_read_tokens: 2100,
            cache_write_tokens: 0,
            output_tokens: 60,
        }),
        ..t0.clone()
    };

    let r0 = PrefixDiffEngine::compare_turns(None, &t0, &align, &pricing);
    let mut r1 = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    r1.findings.push(RuleFinding {
        rule_code: "PS007".to_string(),
        rule_name: "cache-breakpoint-misaligned".to_string(),
        severity: Severity::Warning,
        json_path: "$.system[0]".to_string(),
        explanation: "test".to_string(),
        remediation: "test".to_string(),
        estimated_wasted_tokens: 100,
    });

    let session = PrefixDiffEngine::summarize_session(
        "s-agg",
        "anthropic",
        "claude-sonnet-4-5",
        vec![r0, r1],
    );
    assert_eq!(session.total_turns, 2);
    assert!(session.overall_expected_hit_rate > 0.90);
    assert!(session.overall_actual_hit_rate.expect("actual hit rate") > 0.40);
    assert!(session.total_saved_usd > 0.0);
    assert_eq!(session.findings_by_code.get("PS007"), Some(&1));
}

#[test]
fn pricing_table_covers_all_model_families_and_1h_ttl() {
    let table = PricingTable::builtin();

    let sonnet_5 = table.lookup("anthropic", "claude-sonnet-5");
    assert!((sonnet_5.effective_cache_write_price(Some(300)) - 3.75).abs() < 1e-9);
    assert!((sonnet_5.effective_cache_write_price(Some(3600)) - 6.0).abs() < 1e-9);

    let o3 = table.lookup("openai", "o3");
    assert!((o3.input_per_million_usd - 2.0).abs() < 1e-9);
    assert!((o3.cache_read_per_million_usd - 0.50).abs() < 1e-9);

    let gem4 = table.lookup("gemini", "gemini-4-flash");
    assert!((gem4.cache_read_per_million_usd - 0.015).abs() < 1e-9);

    let ds4 = table.lookup("deepseek", "deepseek-v4");
    assert!((ds4.cache_read_per_million_usd - 0.07).abs() < 1e-9);

    let sglang = table.lookup("sglang", "deepseek-ai/DeepSeek-V3");
    assert!((sglang.input_per_million_usd - 0.0).abs() < f64::EPSILON);
}

#[test]
fn tokenizer_handles_code_prose_and_cjk_reasonably() {
    let rust_code = r#"
pub fn compute_cache_hit_rate(cached: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    (cached as f64 / total as f64).clamp(0.0, 1.0)
}
"#;
    // Real cl100k_base count for this Rust snippet is ~60 tokens (`u64`, `f64`, `0.0`, snake_case, braces).
    let code_tokens = estimate_tokens(rust_code);
    assert!(
        (54..=66).contains(&code_tokens),
        "expected ~60 tokens for Rust function, got {code_tokens}"
    );

    let cjk = "キャッシュ効率を改善する";
    let cjk_tokens = estimate_tokens(cjk);
    assert!(
        (10..=20).contains(&cjk_tokens),
        "expected ~14 tokens for Japanese phrase, got {cjk_tokens}"
    );
}

#[test]
fn empty_session_summary_avoids_negative_zero_usd() {
    let empty = PrefixDiffEngine::summarize_session("empty", "none", "none", Vec::new());
    assert!(!empty.total_estimated_input_usd.is_sign_negative());
    assert!(!empty.total_wasted_usd.is_sign_negative());
    assert!(!empty.total_saved_usd.is_sign_negative());
}

// ============================================================================
// Compound Hardening Regression Tests (C1, C2, C6, H1, H4, H7, M7)
// ============================================================================

#[test]
fn regression_c1_hash_only_utf8_sha256_never_panics() {
    let s0 = vec![PrefixSegment {
        kind: SegmentKind::System,
        json_path: "$.system".to_string(),
        value: Value::Null,
        canonical_bytes: String::new(),
        token_count: 500,
        sha256: "🚀🔥🌟日本語テストabcdef".to_string(),
        item_hashes: Vec::new(),
        array_index_offset: 0,
    }];
    let s1 = vec![PrefixSegment {
        kind: SegmentKind::System,
        json_path: "$.system".to_string(),
        value: Value::Null,
        canonical_bytes: String::new(),
        token_count: 500,
        sha256: "💫🎯✨中文ハッシュ123456".to_string(),
        item_hashes: Vec::new(),
        array_index_offset: 0,
    }];

    let diff = PrefixDiffEngine::compare_segments(&s0, &s1);
    let div = diff.divergence.expect("utf8 hash divergence");
    assert!(div.before_snippet.starts_with("sha256:"));
    assert!(div.after_snippet.starts_with("sha256:"));
}

#[test]
fn regression_c2_saturating_u64_and_usize_overflow_protection() {
    let seg_huge = PrefixSegment {
        kind: SegmentKind::Messages,
        json_path: "$.messages".to_string(),
        value: json!([{"role": "user", "content": "a"}, {"role": "user", "content": "b"}]),
        canonical_bytes: r#"[{"role":"user","content":"a"},{"role":"user","content":"b"}]"#
            .to_string(),
        token_count: u64::MAX,
        sha256: "hash_a".to_string(),
        item_hashes: vec!["h0".to_string(), "h1".to_string()],
        array_index_offset: usize::MAX,
    };
    let seg_huge_2 = PrefixSegment {
        kind: SegmentKind::Messages,
        json_path: "$.messages".to_string(),
        value: json!([{"role": "user", "content": "a"}, {"role": "user", "content": "c"}]),
        canonical_bytes: r#"[{"role":"user","content":"a"},{"role":"user","content":"c"}]"#
            .to_string(),
        token_count: u64::MAX,
        sha256: "hash_b".to_string(),
        item_hashes: vec!["h0".to_string(), "h2".to_string()],
        array_index_offset: usize::MAX,
    };

    let t0 = NormalizedTurn {
        turn_index: usize::MAX,
        session_id: "overflow".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        timestamp: base_ts(),
        segments: vec![seg_huge.clone(), seg_huge],
        cache_breakpoints: Vec::new(),
        ttl_seconds: Some(300),
        usage: Some(CacheUsage {
            total_input_tokens: u64::MAX,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            output_tokens: u64::MAX,
        }),
        raw_request: None,
        partial_prefix: false,
        source_file: None,
        source_line: None,
    };
    let t1 = NormalizedTurn {
        segments: vec![seg_huge_2.clone(), seg_huge_2],
        timestamp: base_ts() + Duration::seconds(10),
        usage: Some(CacheUsage {
            total_input_tokens: u64::MAX,
            cache_read_tokens: u64::MAX,
            cache_write_tokens: 0,
            output_tokens: 10,
        }),
        ..t0.clone()
    };

    assert_eq!(t0.total_tokens(), u64::MAX);
    let align = BlockAlignment {
        min_cacheable_tokens: 1024,
        block_step_tokens: 128,
        max_breakpoints: None,
        uses_explicit_breakpoints: false,
    };
    assert!(align.align_tokens(u64::MAX, &[]) >= 1024);

    let pricing = PricingTable::builtin().lookup("openai", "gpt-4o");
    let r0 = PrefixDiffEngine::compare_turns(None, &t0, &align, &pricing);
    let r1 = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    let sess = PrefixDiffEngine::summarize_session("overflow", "openai", "gpt-4o", vec![r0, r1]);
    assert_eq!(sess.total_input_tokens, u64::MAX);
}

#[test]
fn regression_c6_overall_actual_hit_rate_excludes_cold_start_turn_0() {
    let pricing = PricingTable::builtin().lookup("openai", "gpt-4o");
    let align = BlockAlignment {
        min_cacheable_tokens: 1024,
        block_step_tokens: 128,
        max_breakpoints: None,
        uses_explicit_breakpoints: false,
    };
    let sys = "stable prefix text ".repeat(700);
    let make_t = |idx: usize, total: u64, cached: u64| NormalizedTurn {
        turn_index: idx,
        session_id: "c6-sess".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        timestamp: base_ts() + Duration::seconds((idx as i64) * 10),
        segments: vec![PrefixSegment::from_value(
            SegmentKind::System,
            "$.system",
            json!(sys),
        )],
        cache_breakpoints: Vec::new(),
        ttl_seconds: Some(300),
        usage: Some(CacheUsage {
            total_input_tokens: total,
            cache_read_tokens: cached,
            cache_write_tokens: 0,
            output_tokens: 20,
        }),
        raw_request: None,
        partial_prefix: false,
        source_file: None,
        source_line: None,
    };

    let t0 = make_t(0, 3000, 0);
    let t1 = make_t(1, 3000, 2700);
    let t2 = make_t(2, 3000, 2850);

    let r0 = PrefixDiffEngine::compare_turns(None, &t0, &align, &pricing);
    let r1 = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    let r2 = PrefixDiffEngine::compare_turns(Some(&t1), &t2, &align, &pricing);

    let sess = PrefixDiffEngine::summarize_session("c6-sess", "openai", "gpt-4o", vec![r0, r1, r2]);
    let actual = sess.overall_actual_hit_rate.expect("actual hit rate");
    let expected = (2700.0 + 2850.0) / (3000.0 + 3000.0);
    assert!(
        (actual - expected).abs() < 1e-9,
        "overall_actual_hit_rate must exclude cold-start Turn 0: expected {expected}, got {actual}"
    );
}

#[test]
fn regression_h1_segment_removal_reports_removed_segment_not_next() {
    let tools = PrefixSegment::from_value(SegmentKind::Tools, "$.tools", json!([{"name": "bash"}]));
    let sys = PrefixSegment::from_value(SegmentKind::System, "$.system", json!("Stable system"));
    let msgs = PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([{"role": "user", "content": "hi"}]),
    );

    // Turn 0 had [Tools, System, Messages], Turn 1 removed Tools -> [System, Messages].
    let diff =
        PrefixDiffEngine::compare_segments(&[tools, sys.clone(), msgs.clone()], &[sys, msgs]);
    let div = diff.divergence.expect("tools removal divergence");
    assert_eq!(div.segment_kind, SegmentKind::Tools);
    assert_eq!(div.json_path, "$.tools");
    assert_eq!(div.after_snippet, "<removed segment>");
}

#[test]
fn regression_h4_sort_tool_array_preserves_anthropic_cache_control() {
    // Case 1: Only the final tool carries cache_control -> preserve marker on the NEW final tool after sorting.
    let single_tail = json!({
        "tools": [
            {"name": "zeta", "description": "Last alpha", "input_schema": {"b": 1, "a": 2}},
            {"name": "alpha", "description": "First alpha", "input_schema": {"d": 1, "c": 2}, "cache_control": {"type": "ephemeral"}}
        ]
    });
    let sorted = canonicalize_tools_sorted(&single_tail);
    let tools = sorted["tools"].as_array().expect("tools array");
    assert_eq!(tools[0]["name"], "alpha");
    assert_eq!(tools[1]["name"], "zeta");
    assert!(
        tools[0].get("cache_control").is_none(),
        "cache_control must not move onto non-final sorted tool"
    );
    assert_eq!(
        tools[1]["cache_control"],
        json!({"type": "ephemeral"}),
        "cache_control must stay on the final tool after sorting"
    );

    // Case 2: Multiple tools carry heterogeneous cache_control -> skip array reordering, canonicalize keys inside each tool.
    let multi_cc: Value = serde_json::from_str(
        r#"{
            "tools": [
                {"z": 1, "name": "zeta", "cache_control": {"type": "ephemeral", "ttl": "1h"}},
                {"b": 2, "name": "alpha", "cache_control": {"type": "ephemeral", "ttl": "5m"}}
            ]
        }"#,
    )
    .expect("json");
    let preserved = canonicalize_tools_sorted(&multi_cc);
    let p_tools = preserved["tools"].as_array().expect("tools array");
    assert_eq!(
        p_tools[0]["name"], "zeta",
        "must preserve original array order"
    );
    assert_eq!(p_tools[1]["name"], "alpha");
    assert!(
        preserve_order_json_string(&p_tools[0]).starts_with(r#"{"cache_control":"#),
        "keys inside each tool must still be canonicalized"
    );
}

#[test]
fn regression_h7_hash_only_item_hashes_detect_exact_message_mutation_and_truncation() {
    let full0 = PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([
            {"role": "user", "content": "msg 0"},
            {"role": "user", "content": "msg 1 pending"}
        ]),
    );
    let full1_append = PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([
            {"role": "user", "content": "msg 0"},
            {"role": "user", "content": "msg 1 pending"},
            {"role": "assistant", "content": "msg 2"}
        ]),
    );
    let full1_mutated = PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([
            {"role": "user", "content": "msg 0"},
            {"role": "user", "content": "msg 1 COMPLETED"},
            {"role": "assistant", "content": "msg 2"}
        ]),
    );
    let full1_truncated = PrefixSegment::from_value(
        SegmentKind::Messages,
        "$.messages",
        json!([{"role": "user", "content": "msg 0"}]),
    );

    let strip = |seg: &PrefixSegment| PrefixSegment {
        kind: seg.kind,
        json_path: seg.json_path.clone(),
        value: Value::Null,
        canonical_bytes: String::new(),
        token_count: seg.token_count,
        sha256: seg.sha256.clone(),
        item_hashes: seg.item_hashes.clone(),
        array_index_offset: seg.array_index_offset,
    };

    let h0 = vec![strip(&full0)];
    let h1_app = vec![strip(&full1_append)];
    let h1_mut = vec![strip(&full1_mutated)];
    let h1_trunc = vec![strip(&full1_truncated)];

    let d_app = PrefixDiffEngine::compare_segments(&h0, &h1_app);
    assert!(d_app.divergence.is_none());
    assert_eq!(d_app.matched_prefix_tokens, full0.token_count);

    let d_mut = PrefixDiffEngine::compare_segments(&h0, &h1_mut);
    let div_mut = d_mut
        .divergence
        .expect("mutation detected in hash-only mode");
    assert_eq!(div_mut.json_path, "$.messages[1]");
    assert!(div_mut.before_snippet.starts_with("sha256:"));
    assert!(div_mut.after_snippet.starts_with("sha256:"));
    assert!(!div_mut.after_snippet.contains("COMPLETED"));

    let d_trunc = PrefixDiffEngine::compare_segments(&h0, &h1_trunc);
    let div_trunc = d_trunc
        .divergence
        .expect("truncation detected in hash-only mode");
    assert_eq!(div_trunc.json_path, "$.messages[1]");
    assert_eq!(div_trunc.after_snippet, "<removed element>");
}

#[test]
fn regression_m7_pricing_word_boundary_prevents_o3_false_match() {
    let table = PricingTable::builtin();
    for unrelated in ["demo3", "llama-3-o3bit", "custom-foo3-instruct", "modelv03"] {
        let p = table.lookup("openai", unrelated);
        assert!(
            (p.input_per_million_usd - 0.0).abs() < f64::EPSILON,
            "unrelated model `{unrelated}` must not falsely match `o3`, got {:?}",
            p
        );
    }

    for real_o3 in ["o3", "o3-2025-04-16", "openai/o3", "azure:o3-high"] {
        let p = table.lookup("openai", real_o3);
        assert!(
            (p.input_per_million_usd - 2.0).abs() < 1e-9,
            "real o3 variant `{real_o3}` must match o3 pricing"
        );
    }
}
