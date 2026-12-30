use http::HeaderMap;
use prefixscope_core::{
    BlockAlignment, CacheBreakpoint, CacheUsage, PrefixSegment, SegmentKind, estimate_json_tokens,
};
use serde_json::{Map, Value};

use crate::{ProviderSpec, json_u64, parse_sse_json_events};

const DEFAULT_EPHEMERAL_TTL_SECONDS: u64 = 300;
const EXTENDED_1H_TTL_SECONDS: u64 = 3600;
const ANTHROPIC_MAX_BREAKPOINTS: usize = 4;

/// Anthropic Messages API KV-cache specification (`tools -> system -> messages`,
/// up to 4 explicit `cache_control` breakpoints, 5m/1h TTL, model-dependent min thresholds).
#[derive(Debug, Default, Clone, Copy)]
pub struct AnthropicProvider;

impl ProviderSpec for AnthropicProvider {
    fn id(&self) -> &'static str {
        "anthropic"
    }

    fn detect_request(&self, path: &str, headers: &HeaderMap, body: &Value) -> bool {
        if path.contains("/v1/messages") {
            return true;
        }
        // Do not hijack OpenAI-compatible endpoints just because model name starts with "claude".
        if path.contains("/v1/chat/completions") || path.contains("/v1/responses") {
            return false;
        }
        if headers.contains_key("anthropic-version") {
            return true;
        }
        body.get("model")
            .and_then(Value::as_str)
            .is_some_and(|m| m.to_ascii_lowercase().starts_with("claude"))
    }

    fn extract_prefix_segments(&self, body: &Value) -> Vec<PrefixSegment> {
        let mut segments = Vec::with_capacity(3);

        // Anthropic evaluates cache prefix strictly in order: tools -> system -> messages.
        // Strip Anthropic `cache_control` directives from segment values so sliding cache breakpoints
        // across turns do not cause false PS005/PS004/PS003 prefix divergence findings.
        if let Some(tools) = body.get("tools")
            && !tools.is_null()
            && !tools.as_array().is_some_and(Vec::is_empty)
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::Tools,
                "$.tools",
                strip_tools_cache_control(tools),
            ));
        }

        if let Some(system) = body.get("system")
            && !system.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::System,
                "$.system",
                strip_system_cache_control(system),
            ));
        }

        if let Some(messages) = body.get("messages")
            && !messages.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.messages",
                strip_messages_cache_control(messages),
            ));
        }

        segments
    }

    fn block_alignment(&self, model: &str) -> BlockAlignment {
        let m = model.to_ascii_lowercase();
        let min_cacheable_tokens = if m.contains("opus-4-5")
            || m.contains("opus-4.5")
            || m.contains("opus-4-6")
            || m.contains("opus-4.6")
            || m.contains("opus-5")
            || m.contains("claude-5-opus")
            || m.contains("haiku-4-5")
            || m.contains("haiku-4.5")
            || m.contains("haiku-5")
            || m.contains("claude-5-haiku")
        {
            4096
        } else if m.contains("haiku") {
            2048
        } else {
            1024
        };

        BlockAlignment {
            min_cacheable_tokens,
            block_step_tokens: 1,
            max_breakpoints: Some(ANTHROPIC_MAX_BREAKPOINTS),
            uses_explicit_breakpoints: true,
        }
    }

    fn extract_usage(&self, response_body_or_sse: &[u8]) -> Option<CacheUsage> {
        if response_body_or_sse.is_empty() {
            return None;
        }

        // Fast path: non-streaming JSON response.
        if let Ok(json) = serde_json::from_slice::<Value>(response_body_or_sse) {
            let usage_obj = json
                .get("usage")
                .or_else(|| json.get("message").and_then(|m| m.get("usage")));
            if let Some(u) = usage_obj {
                return parse_anthropic_usage_obj(u);
            }
        }

        // Streaming SSE path (`message_start` carries input/cache usage, `message_delta` carries output).
        let events = parse_sse_json_events(response_body_or_sse);
        let mut found = false;
        let mut uncached_input: u64 = 0;
        let mut cache_write: u64 = 0;
        let mut cache_read: u64 = 0;
        let mut output: u64 = 0;

        for ev in events {
            let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or_default();
            if ev_type == "message_start"
                && let Some(u) = ev.get("message").and_then(|m| m.get("usage"))
            {
                found = true;
                if let Some(v) = json_u64(u, "input_tokens") {
                    uncached_input = v;
                }
                if let Some(v) = json_u64(u, "cache_creation_input_tokens") {
                    cache_write = v;
                }
                if let Some(v) = json_u64(u, "cache_read_input_tokens") {
                    cache_read = v;
                }
                if let Some(v) = json_u64(u, "output_tokens") {
                    output = v;
                }
            } else if ev_type == "message_delta"
                && let Some(u) = ev.get("usage")
            {
                found = true;
                if let Some(v) = json_u64(u, "input_tokens") {
                    uncached_input = v;
                }
                if let Some(v) = json_u64(u, "cache_creation_input_tokens") {
                    cache_write = v;
                }
                if let Some(v) = json_u64(u, "cache_read_input_tokens") {
                    cache_read = v;
                }
                if let Some(v) = json_u64(u, "output_tokens") {
                    output = v;
                }
            }
        }

        if !found {
            return None;
        }

        Some(CacheUsage {
            total_input_tokens: uncached_input
                .saturating_add(cache_write)
                .saturating_add(cache_read),
            cache_read_tokens: cache_read,
            cache_write_tokens: cache_write,
            output_tokens: output,
        })
    }

    fn ttl_seconds(&self, body: &Value) -> Option<u64> {
        let mut max_ttl: Option<u64> = None;

        if let Some(cc) = body.get("cache_control")
            && let Some(ttl) = parse_cache_control_ttl(cc)
        {
            max_ttl = Some(max_ttl.map_or(ttl, |cur| cur.max(ttl)));
        }

        for section in ["tools", "system", "messages"] {
            if let Some(Value::Array(items)) = body.get(section) {
                for item in items {
                    if let Some(cc) = item.get("cache_control")
                        && let Some(ttl) = parse_cache_control_ttl(cc)
                    {
                        max_ttl = Some(max_ttl.map_or(ttl, |cur| cur.max(ttl)));
                    }
                    if let Some(Value::Array(blocks)) = item.get("content") {
                        for block in blocks {
                            if let Some(cc) = block.get("cache_control")
                                && let Some(ttl) = parse_cache_control_ttl(cc)
                            {
                                max_ttl = Some(max_ttl.map_or(ttl, |cur| cur.max(ttl)));
                            }
                        }
                    }
                }
            }
        }

        Some(max_ttl.unwrap_or(DEFAULT_EPHEMERAL_TTL_SECONDS))
    }

    fn cache_breakpoints(&self, body: &Value, segments: &[PrefixSegment]) -> Vec<CacheBreakpoint> {
        let mut breakpoints = Vec::new();
        let mut running_tokens: u64 = 0;

        for seg in segments {
            let seg_start = running_tokens;
            let seg_end = running_tokens.saturating_add(seg.token_count);

            match seg.kind {
                SegmentKind::Tools => {
                    if let Some(Value::Array(tools)) = body.get("tools") {
                        let mut local: u64 = 0;
                        let last_idx = tools.len().saturating_sub(1);
                        for (i, tool) in tools.iter().enumerate() {
                            let stripped = strip_object_cache_control(tool);
                            local = local.saturating_add(estimate_json_tokens(&stripped));
                            if let Some(cc) = tool.get("cache_control")
                                && cc.is_object()
                            {
                                let offset = if i == last_idx {
                                    seg_end
                                } else {
                                    seg_start.saturating_add(local).min(seg_end)
                                };
                                breakpoints.push(CacheBreakpoint {
                                    segment_kind: SegmentKind::Tools,
                                    json_path: format!("$.tools[{i}]"),
                                    token_offset: offset,
                                    ttl_seconds: parse_cache_control_ttl(cc),
                                    inferred: false,
                                });
                            }
                        }
                    }
                }
                SegmentKind::System => {
                    if let Some(Value::Array(blocks)) = body.get("system") {
                        let mut local: u64 = 0;
                        let last_idx = blocks.len().saturating_sub(1);
                        for (i, block) in blocks.iter().enumerate() {
                            let stripped = strip_object_cache_control(block);
                            local = local.saturating_add(estimate_json_tokens(&stripped));
                            if let Some(cc) = block.get("cache_control")
                                && cc.is_object()
                            {
                                let offset = if i == last_idx {
                                    seg_end
                                } else {
                                    seg_start.saturating_add(local).min(seg_end)
                                };
                                breakpoints.push(CacheBreakpoint {
                                    segment_kind: SegmentKind::System,
                                    json_path: format!("$.system[{i}]"),
                                    token_offset: offset,
                                    ttl_seconds: parse_cache_control_ttl(cc),
                                    inferred: false,
                                });
                            }
                        }
                    }
                }
                SegmentKind::Messages => {
                    if let Some(Value::Array(messages)) = body.get("messages") {
                        let mut local: u64 = 0;
                        let last_msg_idx = messages.len().saturating_sub(1);
                        for (i, msg) in messages.iter().enumerate() {
                            let msg_start = seg_start.saturating_add(local);
                            let stripped_msg = strip_message_cache_control(msg);
                            let msg_tokens = estimate_json_tokens(&stripped_msg);
                            local = local.saturating_add(msg_tokens);
                            let msg_end = if i == last_msg_idx {
                                seg_end
                            } else {
                                seg_start.saturating_add(local).min(seg_end)
                            };

                            if let Some(Value::Array(blocks)) = msg.get("content") {
                                let mut block_local: u64 = 0;
                                let last_block_idx = blocks.len().saturating_sub(1);
                                for (j, block) in blocks.iter().enumerate() {
                                    let stripped_block = strip_object_cache_control(block);
                                    block_local = block_local
                                        .saturating_add(estimate_json_tokens(&stripped_block));
                                    if let Some(cc) = block.get("cache_control")
                                        && cc.is_object()
                                    {
                                        let offset = if j == last_block_idx {
                                            msg_end
                                        } else {
                                            msg_start.saturating_add(block_local).min(msg_end)
                                        };
                                        breakpoints.push(CacheBreakpoint {
                                            segment_kind: SegmentKind::Messages,
                                            json_path: format!("$.messages[{i}].content[{j}]"),
                                            token_offset: offset,
                                            ttl_seconds: parse_cache_control_ttl(cc),
                                            inferred: false,
                                        });
                                    }
                                }
                            } else if let Some(cc) = msg.get("cache_control")
                                && cc.is_object()
                            {
                                breakpoints.push(CacheBreakpoint {
                                    segment_kind: SegmentKind::Messages,
                                    json_path: format!("$.messages[{i}]"),
                                    token_offset: msg_end,
                                    ttl_seconds: parse_cache_control_ttl(cc),
                                    inferred: false,
                                });
                            }
                        }
                    }
                }
                SegmentKind::Metadata => {}
            }

            running_tokens = seg_end;
        }

        // Support Anthropic top-level automatic prompt caching (`cache_control` at request root).
        if let Some(cc) = body.get("cache_control")
            && cc.is_object()
        {
            let kind = segments.last().map_or(SegmentKind::Messages, |s| s.kind);
            breakpoints.push(CacheBreakpoint {
                segment_kind: kind,
                json_path: "$.cache_control".to_string(),
                token_offset: running_tokens,
                ttl_seconds: parse_cache_control_ttl(cc),
                inferred: false,
            });
        }

        breakpoints
    }
}

fn strip_object_cache_control(val: &Value) -> Value {
    let Value::Object(map) = val else {
        return val.clone();
    };
    if !map.contains_key("cache_control") {
        return val.clone();
    }
    let mut out = Map::with_capacity(map.len().saturating_sub(1));
    for (k, v) in map {
        if k != "cache_control" {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn strip_tools_cache_control(tools: &Value) -> Value {
    let Value::Array(items) = tools else {
        return strip_object_cache_control(tools);
    };
    Value::Array(items.iter().map(strip_object_cache_control).collect())
}

fn strip_system_cache_control(system: &Value) -> Value {
    let Value::Array(blocks) = system else {
        return strip_object_cache_control(system);
    };
    Value::Array(blocks.iter().map(strip_object_cache_control).collect())
}

fn strip_message_cache_control(msg: &Value) -> Value {
    let Value::Object(map) = msg else {
        return msg.clone();
    };
    let mut out = Map::with_capacity(map.len());
    for (k, v) in map {
        if k == "cache_control" {
            continue;
        }
        if k == "content"
            && let Value::Array(blocks) = v
        {
            out.insert(
                k.clone(),
                Value::Array(blocks.iter().map(strip_object_cache_control).collect()),
            );
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn strip_messages_cache_control(messages: &Value) -> Value {
    let Value::Array(items) = messages else {
        return strip_message_cache_control(messages);
    };
    Value::Array(items.iter().map(strip_message_cache_control).collect())
}

fn parse_anthropic_usage_obj(u: &Value) -> Option<CacheUsage> {
    let input = json_u64(u, "input_tokens").unwrap_or(0);
    let write = json_u64(u, "cache_creation_input_tokens").unwrap_or(0);
    let read = json_u64(u, "cache_read_input_tokens").unwrap_or(0);
    let output = json_u64(u, "output_tokens").unwrap_or(0);

    if input == 0 && write == 0 && read == 0 && output == 0 {
        return None;
    }

    Some(CacheUsage {
        total_input_tokens: input.saturating_add(write).saturating_add(read),
        cache_read_tokens: read,
        cache_write_tokens: write,
        output_tokens: output,
    })
}

fn parse_cache_control_ttl(cc: &Value) -> Option<u64> {
    if !cc.is_object() {
        return None;
    }
    if let Some(ttl_str) = cc.get("ttl").and_then(Value::as_str) {
        return match ttl_str {
            "1h" | "3600s" => Some(EXTENDED_1H_TTL_SECONDS),
            "5m" | "300s" => Some(DEFAULT_EPHEMERAL_TTL_SECONDS),
            other => other.trim_end_matches('s').parse::<u64>().ok(),
        };
    }
    if let Some(secs) = cc.get("ttl").and_then(Value::as_u64) {
        return Some(secs);
    }
    Some(DEFAULT_EPHEMERAL_TTL_SECONDS)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn enforces_tools_system_messages_prefix_hierarchy() {
        let provider = AnthropicProvider;
        let body = json!({
            "model": "claude-sonnet-4-5",
            "messages": [{"role": "user", "content": "hi"}],
            "system": [{"type": "text", "text": "You are helpful."}],
            "tools": [{"name": "read_file", "input_schema": {"type": "object"}}]
        });

        let segs = provider.extract_prefix_segments(&body);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].kind, SegmentKind::Tools);
        assert_eq!(segs[1].kind, SegmentKind::System);
        assert_eq!(segs[2].kind, SegmentKind::Messages);
    }

    #[test]
    fn block_alignment_min_thresholds_and_4_breakpoint_limit() {
        let provider = AnthropicProvider;
        assert_eq!(
            provider
                .block_alignment("claude-sonnet-4-5")
                .min_cacheable_tokens,
            1024
        );
        assert_eq!(
            provider
                .block_alignment("claude-3-5-haiku")
                .min_cacheable_tokens,
            2048
        );
        assert_eq!(
            provider
                .block_alignment("claude-opus-4-5")
                .min_cacheable_tokens,
            4096
        );

        let align = provider.block_alignment("claude-sonnet-4-5");
        assert_eq!(align.max_breakpoints, Some(4));

        let bps = vec![
            CacheBreakpoint {
                segment_kind: SegmentKind::Tools,
                json_path: "$.tools[0]".to_string(),
                token_offset: 1200,
                ttl_seconds: Some(300),
                inferred: false,
            },
            CacheBreakpoint {
                segment_kind: SegmentKind::System,
                json_path: "$.system[0]".to_string(),
                token_offset: 2000,
                ttl_seconds: Some(300),
                inferred: false,
            },
            CacheBreakpoint {
                segment_kind: SegmentKind::Messages,
                json_path: "$.messages[0]".to_string(),
                token_offset: 3000,
                ttl_seconds: Some(300),
                inferred: false,
            },
            CacheBreakpoint {
                segment_kind: SegmentKind::Messages,
                json_path: "$.messages[2]".to_string(),
                token_offset: 4000,
                ttl_seconds: Some(300),
                inferred: false,
            },
            CacheBreakpoint {
                segment_kind: SegmentKind::Messages,
                json_path: "$.messages[4]".to_string(),
                token_offset: 5000,
                ttl_seconds: Some(300),
                inferred: false,
            },
        ];
        assert_eq!(align.surviving_tokens(5000, &bps), 4000);

        let small_bp = vec![CacheBreakpoint {
            segment_kind: SegmentKind::System,
            json_path: "$.system[0]".to_string(),
            token_offset: 500,
            ttl_seconds: Some(300),
            inferred: false,
        }];
        assert_eq!(align.surviving_tokens(500, &small_bp), 0);
    }

    #[test]
    fn parses_json_and_sse_usage_including_1h_ttl() {
        let provider = AnthropicProvider;
        let req_1h = json!({
            "model": "claude-sonnet-4-5",
            "system": [{"type": "text", "text": "hello", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
            "messages": [{"role": "user", "content": "hi"}]
        });
        assert_eq!(provider.ttl_seconds(&req_1h), Some(3600));

        let sse = br#"event: message_start
data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":120,"cache_creation_input_tokens":300,"cache_read_input_tokens":2400,"output_tokens":1}}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"ok"}}

event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":88}}

"#;
        let usage = provider.extract_usage(sse).expect("sse usage");
        assert_eq!(usage.total_input_tokens, 2820);
        assert_eq!(usage.cache_read_tokens, 2400);
        assert_eq!(usage.cache_write_tokens, 300);
        assert_eq!(usage.uncached_input_tokens(), 120);
        assert_eq!(usage.output_tokens, 88);
    }
}
