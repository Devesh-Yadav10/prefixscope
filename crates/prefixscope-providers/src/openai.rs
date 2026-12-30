use http::HeaderMap;
use prefixscope_core::{BlockAlignment, CacheBreakpoint, CacheUsage, PrefixSegment, SegmentKind};
use serde_json::Value;

use crate::{ProviderSpec, json_u64, parse_sse_json_events};

const OPENAI_MIN_CACHEABLE_TOKENS: u64 = 1024;
const OPENAI_BLOCK_STEP_TOKENS: u64 = 128;
const OPENAI_DEFAULT_TTL_SECONDS: u64 = 300;
const OPENAI_EXTENDED_TTL_SECONDS: u64 = 86_400;

/// OpenAI Chat Completions & Responses API KV-cache specification
/// (automatic prefix caching starting at 1024 tokens with 128-token block alignment).
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenAiProvider;

impl ProviderSpec for OpenAiProvider {
    fn id(&self) -> &'static str {
        "openai"
    }

    fn detect_request(&self, path: &str, headers: &HeaderMap, body: &Value) -> bool {
        if path.contains("/v1/chat/completions")
            || path.contains("/v1/responses")
            || path.contains("/v1/completions")
        {
            return true;
        }
        if headers.contains_key("openai-organization") || headers.contains_key("openai-project") {
            return true;
        }
        body.get("model").and_then(Value::as_str).is_some_and(|m| {
            let lc = m.to_ascii_lowercase();
            lc.starts_with("gpt-")
                || lc.starts_with("o1")
                || lc.starts_with("o3")
                || lc.starts_with("o4")
                || lc.starts_with("chatgpt-")
        })
    }

    fn extract_prefix_segments(&self, body: &Value) -> Vec<PrefixSegment> {
        if body.get("input").is_some() && body.get("messages").is_none() {
            return extract_responses_api_segments(body);
        }
        extract_openai_chat_segments(body)
    }

    fn block_alignment(&self, _model: &str) -> BlockAlignment {
        BlockAlignment {
            min_cacheable_tokens: OPENAI_MIN_CACHEABLE_TOKENS,
            block_step_tokens: OPENAI_BLOCK_STEP_TOKENS,
            max_breakpoints: None,
            uses_explicit_breakpoints: false,
        }
    }

    fn extract_usage(&self, response_body_or_sse: &[u8]) -> Option<CacheUsage> {
        extract_openai_usage(response_body_or_sse)
    }

    fn ttl_seconds(&self, body: &Value) -> Option<u64> {
        if let Some(retention) = body.get("prompt_cache_retention").and_then(Value::as_str)
            && retention.eq_ignore_ascii_case("24h")
        {
            return Some(OPENAI_EXTENDED_TTL_SECONDS);
        }
        Some(OPENAI_DEFAULT_TTL_SECONDS)
    }

    fn cache_breakpoints(
        &self,
        _body: &Value,
        _segments: &[PrefixSegment],
    ) -> Vec<CacheBreakpoint> {
        Vec::new()
    }
}

fn extract_responses_api_segments(body: &Value) -> Vec<PrefixSegment> {
    let mut segments = Vec::with_capacity(3);
    if let Some(tools) = body.get("tools")
        && !tools.is_null()
        && !tools.as_array().is_some_and(Vec::is_empty)
    {
        segments.push(PrefixSegment::from_value(
            SegmentKind::Tools,
            "$.tools",
            tools.clone(),
        ));
    }
    if let Some(instructions) = body.get("instructions")
        && !instructions.is_null()
    {
        segments.push(PrefixSegment::from_value(
            SegmentKind::System,
            "$.instructions",
            instructions.clone(),
        ));
    }
    if let Some(input) = body.get("input")
        && !input.is_null()
    {
        segments.push(PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.input",
            input.clone(),
        ));
    }
    segments
}

/// Shared OpenAI Chat Completions prefix segment extractor (also reused by vLLM/SGLang).
pub(crate) fn extract_openai_chat_segments(body: &Value) -> Vec<PrefixSegment> {
    let mut segments = Vec::with_capacity(3);

    if let Some(tools) = body.get("tools")
        && !tools.is_null()
        && !tools.as_array().is_some_and(Vec::is_empty)
    {
        segments.push(PrefixSegment::from_value(
            SegmentKind::Tools,
            "$.tools",
            tools.clone(),
        ));
    } else if let Some(functions) = body.get("functions")
        && !functions.is_null()
        && !functions.as_array().is_some_and(Vec::is_empty)
    {
        segments.push(PrefixSegment::from_value(
            SegmentKind::Tools,
            "$.functions",
            functions.clone(),
        ));
    }

    if let Some(Value::Array(messages)) = body.get("messages") {
        let lead_sys_count = messages
            .iter()
            .take_while(|m| {
                matches!(
                    m.get("role").and_then(Value::as_str),
                    Some("system" | "developer")
                )
            })
            .count();

        if lead_sys_count == 1 {
            segments.push(PrefixSegment::from_value(
                SegmentKind::System,
                "$.messages[0]",
                messages[0].clone(),
            ));
        } else if lead_sys_count > 1 {
            segments.push(PrefixSegment::from_value(
                SegmentKind::System,
                "$.messages",
                Value::Array(messages[..lead_sys_count].to_vec()),
            ));
        }

        if lead_sys_count < messages.len() {
            segments.push(PrefixSegment::from_value_with_offset(
                SegmentKind::Messages,
                "$.messages",
                Value::Array(messages[lead_sys_count..].to_vec()),
                lead_sys_count,
            ));
        }
    } else if let Some(prompt) = body.get("prompt")
        && !prompt.is_null()
    {
        segments.push(PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.prompt",
            prompt.clone(),
        ));
    }

    segments
}

/// Shared usage extractor for OpenAI Chat Completions, Responses API, DeepSeek, and vLLM/SGLang.
pub(crate) fn extract_openai_usage(response_body_or_sse: &[u8]) -> Option<CacheUsage> {
    if response_body_or_sse.is_empty() {
        return None;
    }

    if let Ok(json) = serde_json::from_slice::<Value>(response_body_or_sse)
        && let Some(usage) = parse_openai_usage_event(&json)
    {
        return Some(usage);
    }

    let mut latest: Option<CacheUsage> = None;
    for ev in parse_sse_json_events(response_body_or_sse) {
        if let Some(usage) = parse_openai_usage_event(&ev) {
            latest = Some(usage);
        }
    }
    latest
}

fn parse_openai_usage_event(val: &Value) -> Option<CacheUsage> {
    let usage = val.get("usage").filter(|u| u.is_object()).or_else(|| {
        val.get("response")
            .and_then(|r| r.get("usage"))
            .filter(|u| u.is_object())
    })?;

    // Chat Completions shape (`prompt_tokens`, `prompt_tokens_details.cached_tokens`).
    if let Some(prompt_tokens) = json_u64(usage, "prompt_tokens") {
        let cached = usage
            .get("prompt_tokens_details")
            .and_then(|d| json_u64(d, "cached_tokens"))
            .or_else(|| json_u64(usage, "prompt_cache_hit_tokens"))
            .or_else(|| json_u64(usage, "cached_tokens"))
            .unwrap_or(0);
        let output = json_u64(usage, "completion_tokens").unwrap_or(0);
        return Some(CacheUsage {
            total_input_tokens: prompt_tokens,
            cache_read_tokens: cached.min(prompt_tokens),
            cache_write_tokens: 0,
            output_tokens: output,
        });
    }

    // Responses API shape (`input_tokens`, `input_tokens_details.cached_tokens`).
    if let Some(input_tokens) = json_u64(usage, "input_tokens") {
        let cached = usage
            .get("input_tokens_details")
            .and_then(|d| json_u64(d, "cached_tokens"))
            .or_else(|| json_u64(usage, "cached_tokens"))
            .unwrap_or(0);
        let output = json_u64(usage, "output_tokens").unwrap_or(0);
        return Some(CacheUsage {
            total_input_tokens: input_tokens,
            cache_read_tokens: cached.min(input_tokens),
            cache_write_tokens: 0,
            output_tokens: output,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extracts_chat_completions_and_responses_api_segments() {
        let provider = OpenAiProvider;

        let chat = json!({
            "model": "gpt-4o",
            "tools": [{"type": "function", "function": {"name": "search"}}],
            "messages": [
                {"role": "system", "content": "Be concise."},
                {"role": "user", "content": "Hello"},
                {"role": "assistant", "content": "Hi"}
            ]
        });
        let segs = provider.extract_prefix_segments(&chat);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].kind, SegmentKind::Tools);
        assert_eq!(segs[1].kind, SegmentKind::System);
        assert_eq!(segs[1].json_path, "$.messages[0]");
        assert_eq!(segs[2].kind, SegmentKind::Messages);
        assert_eq!(segs[2].array_index_offset, 1);

        let responses = json!({
            "model": "gpt-5",
            "instructions": "You are a coding agent.",
            "tools": [{"type": "function", "name": "run_tests"}],
            "input": [{"role": "user", "content": "Fix bug"}]
        });
        let r_segs = provider.extract_prefix_segments(&responses);
        assert_eq!(r_segs.len(), 3);
        assert_eq!(r_segs[0].kind, SegmentKind::Tools);
        assert_eq!(r_segs[1].kind, SegmentKind::System);
        assert_eq!(r_segs[1].json_path, "$.instructions");
        assert_eq!(r_segs[2].kind, SegmentKind::Messages);
        assert_eq!(r_segs[2].json_path, "$.input");
    }

    #[test]
    fn block_alignment_1024_min_and_128_step() {
        let align = OpenAiProvider.block_alignment("gpt-4.1");
        assert_eq!(align.min_cacheable_tokens, 1024);
        assert_eq!(align.block_step_tokens, 128);
        assert_eq!(align.surviving_tokens(200, &[]), 0);
        assert_eq!(align.surviving_tokens(1024, &[]), 1024);
        assert_eq!(align.surviving_tokens(1100, &[]), 1024);
        assert_eq!(align.surviving_tokens(1500, &[]), 1408);
    }

    #[test]
    fn parses_chat_and_responses_usage_from_json_and_sse() {
        let provider = OpenAiProvider;

        let chat_json = br#"{
            "id": "chatcmpl-1",
            "usage": {
                "prompt_tokens": 2048,
                "completion_tokens": 64,
                "prompt_tokens_details": {"cached_tokens": 1792}
            }
        }"#;
        let u1 = provider.extract_usage(chat_json).expect("chat usage");
        assert_eq!(u1.total_input_tokens, 2048);
        assert_eq!(u1.cache_read_tokens, 1792);
        assert_eq!(u1.output_tokens, 64);

        let resp_sse = br#"event: response.completed
data: {"type":"response.completed","response":{"usage":{"input_tokens":3200,"output_tokens":150,"input_tokens_details":{"cached_tokens":2816}}}}

data: [DONE]
"#;
        let u2 = provider.extract_usage(resp_sse).expect("responses usage");
        assert_eq!(u2.total_input_tokens, 3200);
        assert_eq!(u2.cache_read_tokens, 2816);
        assert_eq!(u2.output_tokens, 150);
    }
}
