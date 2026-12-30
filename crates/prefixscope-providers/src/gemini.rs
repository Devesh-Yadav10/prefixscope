use http::HeaderMap;
use prefixscope_core::{BlockAlignment, CacheBreakpoint, CacheUsage, PrefixSegment, SegmentKind};
use serde_json::Value;

use crate::{ProviderSpec, json_u64, parse_sse_json_events};

const GEMINI_DEFAULT_TTL_SECONDS: u64 = 300;

/// Google Gemini API KV-cache specification (`systemInstruction` + `tools` + `contents`,
/// implicit caching and `cachedContentTokenCount` usage tracking).
#[derive(Debug, Default, Clone, Copy)]
pub struct GeminiProvider;

impl ProviderSpec for GeminiProvider {
    fn id(&self) -> &'static str {
        "gemini"
    }

    fn detect_request(&self, path: &str, headers: &HeaderMap, body: &Value) -> bool {
        if path.contains(":generateContent")
            || path.contains(":streamGenerateContent")
            || path.contains("/v1beta/models/")
        {
            return true;
        }
        // Do not hijack OpenAI-compatible endpoints just because model name contains "gemini".
        if path.contains("/v1/chat/completions") || path.contains("/v1/responses") {
            return false;
        }
        if headers.contains_key("x-goog-api-key") {
            return true;
        }
        if body.get("contents").is_some()
            || body.get("systemInstruction").is_some()
            || body.get("system_instruction").is_some()
        {
            return true;
        }
        body.get("model")
            .and_then(Value::as_str)
            .is_some_and(|m| m.to_ascii_lowercase().contains("gemini"))
    }

    fn extract_prefix_segments(&self, body: &Value) -> Vec<PrefixSegment> {
        let mut segments = Vec::with_capacity(3);

        if let Some(sys) = body.get("systemInstruction")
            && !sys.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::System,
                "$.systemInstruction",
                sys.clone(),
            ));
        } else if let Some(sys) = body.get("system_instruction")
            && !sys.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::System,
                "$.system_instruction",
                sys.clone(),
            ));
        }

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

        if let Some(contents) = body.get("contents")
            && !contents.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::Messages,
                "$.contents",
                contents.clone(),
            ));
        }

        segments
    }

    fn block_alignment(&self, model: &str) -> BlockAlignment {
        let lc = model.to_ascii_lowercase();
        let min_cacheable_tokens = if lc.contains("flash") { 1024 } else { 2048 };
        BlockAlignment {
            min_cacheable_tokens,
            block_step_tokens: 1,
            max_breakpoints: None,
            uses_explicit_breakpoints: false,
        }
    }

    fn extract_usage(&self, response_body_or_sse: &[u8]) -> Option<CacheUsage> {
        if response_body_or_sse.is_empty() {
            return None;
        }

        if let Ok(json) = serde_json::from_slice::<Value>(response_body_or_sse) {
            if let Some(usage) = parse_gemini_usage(&json) {
                return Some(usage);
            }
            // Gemini non-SSE streaming returns a JSON array of chunk objects.
            if let Value::Array(chunks) = json {
                let mut latest = None;
                for chunk in chunks {
                    if let Some(usage) = parse_gemini_usage(&chunk) {
                        latest = Some(usage);
                    }
                }
                if latest.is_some() {
                    return latest;
                }
            }
        }

        let mut latest = None;
        for ev in parse_sse_json_events(response_body_or_sse) {
            if let Some(usage) = parse_gemini_usage(&ev) {
                latest = Some(usage);
            }
        }
        latest
    }

    fn ttl_seconds(&self, _body: &Value) -> Option<u64> {
        Some(GEMINI_DEFAULT_TTL_SECONDS)
    }

    fn cache_breakpoints(
        &self,
        _body: &Value,
        _segments: &[PrefixSegment],
    ) -> Vec<CacheBreakpoint> {
        Vec::new()
    }
}

/// Extracts a Gemini model identifier from REST URLs such as
/// `/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse`.
#[must_use]
pub fn extract_model_from_path(path: &str) -> Option<String> {
    let without_query = path.split('?').next().unwrap_or(path);
    let idx = without_query.find("/models/")?;
    let rest = &without_query[idx + "/models/".len()..];
    let model = rest.split([':', '/']).next().unwrap_or_default().trim();
    if model.is_empty() {
        None
    } else {
        Some(model.to_string())
    }
}

fn parse_gemini_usage(val: &Value) -> Option<CacheUsage> {
    let meta = val
        .get("usageMetadata")
        .or_else(|| val.get("usage_metadata"))?;
    let prompt =
        json_u64(meta, "promptTokenCount").or_else(|| json_u64(meta, "prompt_token_count"))?;
    let cached = json_u64(meta, "cachedContentTokenCount")
        .or_else(|| json_u64(meta, "cached_content_token_count"))
        .unwrap_or(0);
    let output = json_u64(meta, "candidatesTokenCount")
        .or_else(|| json_u64(meta, "candidates_token_count"))
        .unwrap_or(0);

    Some(CacheUsage {
        total_input_tokens: prompt,
        cache_read_tokens: cached.min(prompt),
        cache_write_tokens: 0,
        output_tokens: output,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extracts_segments_and_usage_from_gemini_json_and_sse() {
        let provider = GeminiProvider;
        let body = json!({
            "systemInstruction": {"parts": [{"text": "System instructions"}]},
            "tools": [{"functionDeclarations": [{"name": "lookup"}]}],
            "contents": [{"role": "user", "parts": [{"text": "Hello"}]}]
        });

        let segs = provider.extract_prefix_segments(&body);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].kind, SegmentKind::System);
        assert_eq!(segs[1].kind, SegmentKind::Tools);
        assert_eq!(segs[2].kind, SegmentKind::Messages);

        let resp = br#"{
            "candidates": [],
            "usageMetadata": {
                "promptTokenCount": 4200,
                "cachedContentTokenCount": 3600,
                "candidatesTokenCount": 140
            }
        }"#;
        let usage = provider.extract_usage(resp).expect("gemini usage");
        assert_eq!(usage.total_input_tokens, 4200);
        assert_eq!(usage.cache_read_tokens, 3600);
        assert_eq!(usage.output_tokens, 140);

        let sse = br#"data: {"usageMetadata":{"promptTokenCount":4200,"cachedContentTokenCount":3600,"candidatesTokenCount":12}}

data: {"usageMetadata":{"promptTokenCount":4200,"cachedContentTokenCount":3600,"candidatesTokenCount":95}}
"#;
        let sse_usage = provider.extract_usage(sse).expect("gemini sse usage");
        assert_eq!(sse_usage.output_tokens, 95);
        assert_eq!(sse_usage.cache_read_tokens, 3600);
    }
}
