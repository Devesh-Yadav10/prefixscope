use chrono::{DateTime, Duration};
use http::{HeaderMap, HeaderValue};
use prefixscope_core::{PrefixDiffEngine, PricingTable, SegmentKind};
use prefixscope_providers::{
    AnthropicProvider, GeminiProvider, OpenAiProvider, ProviderRegistry, ProviderSpec,
    VllmProvider, build_normalized_turn, build_normalized_turn_with_path,
};
use serde_json::json;

fn ts(offset_secs: i64) -> DateTime<chrono::Utc> {
    DateTime::from_timestamp(1_767_090_000, 0).expect("valid ts") + Duration::seconds(offset_secs)
}

#[test]
fn anthropic_multi_turn_breakpoint_survival_and_cache_bust() {
    let provider = AnthropicProvider;
    let pricing = PricingTable::builtin().lookup("anthropic", "claude-sonnet-4-5");
    let align = provider.block_alignment("claude-sonnet-4-5");

    let big_system = "You are a disciplined systems engineer reviewing Rust code. ".repeat(150);

    let req0 = json!({
        "model": "claude-sonnet-4-5",
        "tools": [
            {"name": "read_file", "description": "Read a file", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}
        ],
        "system": [
            {"type": "text", "text": big_system, "cache_control": {"type": "ephemeral"}}
        ],
        "messages": [
            {"role": "user", "content": "Inspect lib.rs"}
        ]
    });
    let sse0 = br#"event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":20,"cache_creation_input_tokens":1550,"cache_read_input_tokens":0,"output_tokens":1}}}
event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":64}}
"#;

    let req1 = json!({
        "model": "claude-sonnet-4-5",
        "tools": req0["tools"],
        "system": req0["system"],
        "messages": [
            {"role": "user", "content": "Inspect lib.rs"},
            {"role": "assistant", "content": "Looks clean."},
            {"role": "user", "content": "Now inspect diff.rs"}
        ]
    });
    let sse1 = br#"event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":35,"cache_creation_input_tokens":0,"cache_read_input_tokens":1550,"output_tokens":1}}}
event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":42}}
"#;

    // Turn 2 mutates the system prompt -> busts the entire cached system breakpoint!
    let mut req2 = req1.clone();
    req2["system"][0]["text"] = json!(format!("Time: 2026-12-30T07:30:00Z\n{big_system}"));

    let t0 = build_normalized_turn(&provider, 0, "anth-1", ts(0), &req0, Some(sse0), true);
    let t1 = build_normalized_turn(&provider, 1, "anth-1", ts(20), &req1, Some(sse1), true);
    let t2 = build_normalized_turn(&provider, 2, "anth-1", ts(40), &req2, None, true);

    assert_eq!(t0.cache_breakpoints.len(), 1);
    assert_eq!(t0.cache_breakpoints[0].json_path, "$.system[0]");
    assert!(t0.cache_breakpoints[0].token_offset >= 1024);

    let r1 = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    assert!(r1.divergence.is_none());
    assert_eq!(r1.busted_tokens, 0);
    assert_eq!(
        r1.survived_cached_tokens,
        t0.cache_breakpoints[0].token_offset
    );
    assert!(r1.actual_hit_rate.expect("actual hit rate") > 0.95);

    let r2 = PrefixDiffEngine::compare_turns(Some(&t1), &t2, &align, &pricing);
    assert!(r2.divergence.is_some());
    assert_eq!(r2.survived_cached_tokens, 0);
    assert_eq!(r2.busted_tokens, r2.prev_cacheable_tokens);
    assert!(r2.cost.wasted_usd > 0.0);
}

#[test]
fn anthropic_4_breakpoint_limit_and_model_min_thresholds_and_auto_cache_control() {
    let provider = AnthropicProvider;
    assert_eq!(
        provider
            .block_alignment("claude-3-5-sonnet")
            .min_cacheable_tokens,
        1024
    );
    assert_eq!(
        provider
            .block_alignment("claude-4-haiku")
            .min_cacheable_tokens,
        2048
    );
    assert_eq!(
        provider
            .block_alignment("claude-opus-4-6")
            .min_cacheable_tokens,
        4096
    );
    assert_eq!(
        provider
            .block_alignment("claude-haiku-4-5")
            .min_cacheable_tokens,
        4096
    );

    // Top-level automatic cache_control produces a breakpoint covering the full prompt.
    let auto_req = json!({
        "model": "claude-sonnet-4-5",
        "cache_control": {"type": "ephemeral", "ttl": "1h"},
        "system": "Instruction ".repeat(1100),
        "messages": [{"role": "user", "content": "Hello"}]
    });
    let turn = build_normalized_turn(&provider, 0, "auto", ts(0), &auto_req, None, false);
    assert_eq!(turn.ttl_seconds, Some(3600));
    assert_eq!(turn.cache_breakpoints.len(), 1);
    assert_eq!(turn.cache_breakpoints[0].json_path, "$.cache_control");
    assert_eq!(turn.cache_breakpoints[0].token_offset, turn.total_tokens());
    assert!(
        turn.raw_request.is_none(),
        "hash_only mode must omit raw_request"
    );
}

#[test]
fn anthropic_sse_parser_handles_malformed_lines_without_panicking() {
    let provider = AnthropicProvider;
    let noisy_sse = b"event: ping\ndata: {broken json\ndata: [DONE]\ndata: \nnot even sse\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50,\"cache_read_input_tokens\":1200}}}\n";
    let usage = provider.extract_usage(noisy_sse).expect("recovered usage");
    assert_eq!(usage.total_input_tokens, 1250);
    assert_eq!(usage.cache_read_tokens, 1200);
    assert_eq!(provider.extract_usage(b"garbage bytes only"), None);
}

#[test]
fn openai_mutation_at_token_1500_preserves_first_1024_block_vs_token_200_busts_all() {
    let provider = OpenAiProvider;
    let align = provider.block_alignment("gpt-4o");
    let pricing = PricingTable::builtin().lookup("openai", "gpt-4o");

    // Case 1: Stable 1500-token system prompt + diverging tail around token 1500.
    let prefix_1500 = "stable context token word ".repeat(375);
    let tail_a = "variant alpha content line ".repeat(150);
    let tail_b = "variant omega content line ".repeat(150);

    let req0 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": format!("{prefix_1500}{tail_a}")},
            {"role": "user", "content": "Hello"}
        ]
    });
    let req1 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": format!("{prefix_1500}{tail_b}")},
            {"role": "user", "content": "Hello"}
        ]
    });

    let t0 = build_normalized_turn(&provider, 0, "oai-1", ts(0), &req0, None, true);
    let t1 = build_normalized_turn(&provider, 1, "oai-1", ts(10), &req1, None, true);
    let rep_1500 = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);

    assert!(rep_1500.survived_cached_tokens >= 1024);
    assert_eq!((rep_1500.survived_cached_tokens - 1024) % 128, 0);
    assert!(rep_1500.busted_tokens > 0);

    // Case 2: Divergence at ~200 tokens -> 0 blocks survive.
    let prefix_200 = "stable context token word ".repeat(45);
    let body_a = "long body alpha section ".repeat(450);
    let body_b = "long body omega section ".repeat(450);

    let req_early0 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": format!("{prefix_200}{body_a}")},
            {"role": "user", "content": "Hello"}
        ]
    });
    let req_early1 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": format!("{prefix_200}{body_b}")},
            {"role": "user", "content": "Hello"}
        ]
    });

    let e0 = build_normalized_turn(&provider, 0, "oai-2", ts(0), &req_early0, None, true);
    let e1 = build_normalized_turn(&provider, 1, "oai-2", ts(10), &req_early1, None, true);
    let rep_200 = PrefixDiffEngine::compare_turns(Some(&e0), &e1, &align, &pricing);

    assert_eq!(rep_200.survived_cached_tokens, 0);
    assert_eq!(rep_200.busted_tokens, rep_200.prev_cacheable_tokens);
    assert!(rep_200.busted_tokens >= 1024);
}

#[test]
fn openai_chat_system_offset_preserves_exact_message_json_paths() {
    let provider = OpenAiProvider;
    let align = provider.block_alignment("gpt-4.1");
    let pricing = PricingTable::builtin().lookup("openai", "gpt-4.1");

    let req0 = json!({
        "model": "gpt-4.1",
        "messages": [
            {"role": "system", "content": "System prompt"},
            {"role": "user", "content": "Question 1"},
            {"role": "assistant", "content": "Pending answer"}
        ]
    });
    let req1 = json!({
        "model": "gpt-4.1",
        "messages": [
            {"role": "system", "content": "System prompt"},
            {"role": "user", "content": "Question 1"},
            {"role": "assistant", "content": "Completed answer"},
            {"role": "user", "content": "Follow up"}
        ]
    });

    let t0 = build_normalized_turn(&provider, 0, "oai-path", ts(0), &req0, None, true);
    let t1 = build_normalized_turn(&provider, 1, "oai-path", ts(15), &req1, None, true);
    let rep = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    let div = rep.divergence.expect("divergence in assistant message");
    assert_eq!(div.segment_kind, SegmentKind::Messages);
    assert_eq!(div.json_path, "$.messages[2].content");
}

#[test]
fn openai_responses_api_handles_24h_retention_and_append() {
    let provider = OpenAiProvider;
    let align = provider.block_alignment("gpt-5");
    let pricing = PricingTable::builtin().lookup("openai", "gpt-5");

    let instructions = "You are a helpful agent. ".repeat(300);
    let req0 = json!({
        "model": "gpt-5",
        "prompt_cache_retention": "24h",
        "instructions": instructions,
        "input": [{"role": "user", "content": "Step 1"}]
    });
    let req1 = json!({
        "model": "gpt-5",
        "prompt_cache_retention": "24h",
        "instructions": instructions,
        "input": [
            {"role": "user", "content": "Step 1"},
            {"role": "assistant", "content": "Done 1"},
            {"role": "user", "content": "Step 2"}
        ]
    });

    let t0 = build_normalized_turn(&provider, 0, "resp", ts(0), &req0, None, true);
    let t1 = build_normalized_turn(&provider, 1, "resp", ts(3600), &req1, None, true);
    assert_eq!(t0.ttl_seconds, Some(86_400));

    let rep = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    assert!(!rep.ttl_expired);
    assert!(rep.divergence.is_none());
    assert!(rep.survived_cached_tokens >= 1024);
}

#[test]
fn gemini_extracts_segments_array_chunks_and_flash_vs_pro_alignment() {
    let provider = GeminiProvider;
    assert_eq!(
        provider
            .block_alignment("gemini-2.5-flash")
            .min_cacheable_tokens,
        1024
    );
    assert_eq!(
        provider
            .block_alignment("gemini-2.5-pro")
            .min_cacheable_tokens,
        2048
    );

    let array_stream = br#"[
        {"usageMetadata": {"promptTokenCount": 3000, "cachedContentTokenCount": 2500, "candidatesTokenCount": 10}},
        {"usageMetadata": {"promptTokenCount": 3000, "cachedContentTokenCount": 2500, "candidatesTokenCount": 77}}
    ]"#;
    let usage = provider
        .extract_usage(array_stream)
        .expect("gemini array stream usage");
    assert_eq!(usage.total_input_tokens, 3000);
    assert_eq!(usage.cache_read_tokens, 2500);
    assert_eq!(usage.output_tokens, 77);
}

#[test]
fn vllm_block_size_simulation_and_zero_dollar_local_pricing() {
    let provider = VllmProvider::new(64);
    let align = provider.block_alignment("Qwen/Qwen3-32B");
    let pricing = PricingTable::builtin().lookup("vllm", "Qwen/Qwen3-32B");

    let req0 = json!({
        "model": "Qwen/Qwen3-32B",
        "messages": [
            {"role": "system", "content": "local system prompt ".repeat(40)},
            {"role": "user", "content": "first query"}
        ]
    });
    let req1 = json!({
        "model": "Qwen/Qwen3-32B",
        "messages": [
            {"role": "system", "content": "MUTATED local system prompt ".repeat(40)},
            {"role": "user", "content": "first query"}
        ]
    });

    let t0 = build_normalized_turn(&provider, 0, "local-1", ts(0), &req0, None, true);
    let t1 = build_normalized_turn(&provider, 1, "local-1", ts(7200), &req1, None, true);

    let rep = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    assert!(
        !rep.ttl_expired,
        "vLLM uses LRU HBM eviction without wall-clock TTL"
    );
    assert!(rep.busted_tokens >= 64);
    assert!((rep.cost.wasted_usd - 0.0).abs() < f64::EPSILON);
}

#[test]
fn provider_registry_detects_via_headers_and_custom_hints() {
    let reg = ProviderRegistry::default_registry();

    let mut anth_headers = HeaderMap::new();
    anth_headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
    assert_eq!(
        reg.detect("/custom-proxy", &anth_headers, &json!({}))
            .map(ProviderSpec::id),
        Some("anthropic")
    );

    let mut goog_headers = HeaderMap::new();
    goog_headers.insert("x-goog-api-key", HeaderValue::from_static("redacted"));
    assert_eq!(
        reg.detect("/custom-proxy", &goog_headers, &json!({}))
            .map(ProviderSpec::id),
        Some("gemini")
    );

    let mut vllm_headers = HeaderMap::new();
    vllm_headers.insert("x-prefixscope-provider", HeaderValue::from_static("sglang"));
    assert_eq!(
        reg.detect(
            "/v1/chat/completions",
            &vllm_headers,
            &json!({"model": "custom"})
        )
        .map(ProviderSpec::id),
        Some("vllm")
    );
}

// ============================================================================
// Compound Hardening Regression Tests (C2, H5, H6, M7)
// ============================================================================

#[test]
fn regression_c2_anthropic_usage_saturates_on_u64_max() {
    let provider = AnthropicProvider;
    let body = format!(
        r#"{{"usage":{{"input_tokens":{},"cache_creation_input_tokens":500,"cache_read_input_tokens":500,"output_tokens":10}}}}"#,
        u64::MAX
    );
    let usage = provider.extract_usage(body.as_bytes()).expect("usage");
    assert_eq!(usage.total_input_tokens, u64::MAX);
}

#[test]
fn regression_h5_anthropic_sliding_cache_control_does_not_trigger_divergence() {
    let provider = AnthropicProvider;
    let align = provider.block_alignment("claude-sonnet-4-5");
    let pricing = PricingTable::builtin().lookup("anthropic", "claude-sonnet-4-5");
    let big_sys = "Stable Anthropic instruction block for sliding breakpoint test. ".repeat(140);

    let req0 = json!({
        "model": "claude-sonnet-4-5",
        "system": [{"type": "text", "text": big_sys, "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "Turn 0 question", "cache_control": {"type": "ephemeral"}}]}
        ]
    });
    // Turn 1 removes cache_control from messages[0] and slides it to messages[2].
    let req1 = json!({
        "model": "claude-sonnet-4-5",
        "system": [{"type": "text", "text": big_sys, "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "Turn 0 question"}]},
            {"role": "assistant", "content": [{"type": "text", "text": "Turn 0 reply"}]},
            {"role": "user", "content": [{"type": "text", "text": "Turn 1 follow-up", "cache_control": {"type": "ephemeral"}}]}
        ]
    });

    let t0 = build_normalized_turn(&provider, 0, "slide-1", ts(0), &req0, None, true);
    let t1 = build_normalized_turn(&provider, 1, "slide-1", ts(15), &req1, None, true);

    assert_eq!(t0.cache_breakpoints.len(), 2);
    assert_eq!(
        t0.cache_breakpoints[1].json_path,
        "$.messages[0].content[0]"
    );
    assert_eq!(t1.cache_breakpoints.len(), 2);
    assert_eq!(
        t1.cache_breakpoints[1].json_path,
        "$.messages[2].content[0]"
    );

    let report = PrefixDiffEngine::compare_turns(Some(&t0), &t1, &align, &pricing);
    assert!(
        report.divergence.is_none(),
        "sliding cache_control must not cause prefix divergence: {:?}",
        report.divergence
    );
    assert_eq!(report.busted_tokens, 0);
    assert!(report.survived_cached_tokens >= 1024);
}

#[test]
fn regression_h6_chat_completions_not_hijacked_and_gemini_model_from_path() {
    let reg = ProviderRegistry::default_registry();
    let headers = HeaderMap::new();

    // OpenAI-compatible gateways sending claude/gemini models on /v1/chat/completions or /v1/responses
    // must NOT be hijacked by AnthropicProvider or GeminiProvider.
    assert_eq!(
        reg.detect(
            "/v1/chat/completions",
            &headers,
            &json!({"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "hi"}]})
        )
        .map(ProviderSpec::id),
        Some("openai")
    );
    assert_eq!(
        reg.detect(
            "/v1/chat/completions",
            &headers,
            &json!({"model": "gemini-2.5-flash", "messages": [{"role": "user", "content": "hi"}]})
        )
        .map(ProviderSpec::id),
        Some("openai")
    );
    assert_eq!(
        reg.detect(
            "/v1/responses",
            &headers,
            &json!({"model": "gemini-2.5-pro", "input": []})
        )
        .map(ProviderSpec::id),
        Some("openai")
    );

    // Native Gemini REST path without "model" in body extracts "gemini-2.5-flash" from path.
    let path = "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse";
    let body = json!({"contents": [{"role": "user", "parts": [{"text": "hello"}]}]});
    let gem = reg.detect(path, &headers, &body).expect("gemini");
    assert_eq!(gem.id(), "gemini");

    let turn = build_normalized_turn_with_path(gem, 0, "g1", ts(0), Some(path), &body, None, false);
    assert_eq!(turn.model, "gemini-2.5-flash");
    assert_eq!(gem.block_alignment(&turn.model).min_cacheable_tokens, 1024);
}

#[test]
fn regression_m7_vllm_does_not_hijack_openai_legacy_completions() {
    let reg = ProviderRegistry::default_registry();
    let headers = HeaderMap::new();

    for legacy in ["gpt-3.5-turbo-instruct", "text-davinci-003", "davinci-002"] {
        assert_eq!(
            reg.detect(
                "/v1/completions",
                &headers,
                &json!({"model": legacy, "prompt": "hi"})
            )
            .map(ProviderSpec::id),
            Some("openai"),
            "legacy OpenAI model `{legacy}` on /v1/completions must route to openai"
        );
    }

    assert_eq!(
        reg.detect(
            "/v1/completions",
            &headers,
            &json!({"model": "custom-local-llm", "prompt": "hi"})
        )
        .map(ProviderSpec::id),
        Some("vllm")
    );
}
