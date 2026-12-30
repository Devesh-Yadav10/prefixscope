use http::HeaderMap;
use prefixscope_core::{BlockAlignment, CacheBreakpoint, CacheUsage, PrefixSegment};
use serde_json::Value;

use crate::ProviderSpec;
use crate::openai::{extract_openai_chat_segments, extract_openai_usage};

/// Local / self-hosted vLLM and SGLang KV-cache specification (OpenAI-compatible wire protocol
/// with configurable KV page block size, typically 16 or 64 tokens for APC / RadixAttention).
#[derive(Debug, Clone, Copy)]
pub struct VllmProvider {
    kv_block_size: u64,
}

impl Default for VllmProvider {
    fn default() -> Self {
        Self::new(16)
    }
}

impl VllmProvider {
    /// Creates a vLLM/SGLang provider simulating KV block pages of `kv_block_size` tokens (e.g. 16 or 64).
    #[must_use]
    pub const fn new(kv_block_size: u64) -> Self {
        let clamped = if kv_block_size == 0 {
            16
        } else {
            kv_block_size
        };
        Self {
            kv_block_size: clamped,
        }
    }

    /// Configured KV-cache block size in tokens.
    #[must_use]
    pub const fn kv_block_size(&self) -> u64 {
        self.kv_block_size
    }
}

impl ProviderSpec for VllmProvider {
    fn id(&self) -> &'static str {
        "vllm"
    }

    fn detect_request(&self, path: &str, headers: &HeaderMap, body: &Value) -> bool {
        if let Some(hint) = headers
            .get("x-prefixscope-provider")
            .and_then(|v| v.to_str().ok())
            && (hint.eq_ignore_ascii_case("vllm") || hint.eq_ignore_ascii_case("sglang"))
        {
            return true;
        }

        // Detect vLLM/SGLang-specific sampling/prefix fields.
        if body.get("cache_salt").is_some()
            || body.get("guided_json").is_some()
            || body.get("repetition_penalty").is_some()
            || body.get("use_beam_search").is_some()
        {
            return true;
        }

        if let Some(model) = body.get("model").and_then(Value::as_str) {
            let lc = model.to_ascii_lowercase();
            if lc.starts_with("vllm/")
                || lc.starts_with("sglang/")
                || lc.starts_with("local/")
                || lc.starts_with("qwen/")
                || lc.starts_with("meta-llama/")
                || lc.starts_with("mistralai/")
                || lc.starts_with("deepseek-ai/")
            {
                return true;
            }
        }

        if path.contains("/v1/completions") && !path.contains("/chat/completions") {
            let is_openai_legacy = body.get("model").and_then(Value::as_str).is_some_and(|m| {
                let lc = m.to_ascii_lowercase();
                lc.starts_with("gpt-")
                    || lc.starts_with("text-")
                    || lc.starts_with("davinci")
                    || lc.starts_with("babbage")
                    || lc.starts_with("curie")
                    || lc.starts_with("ada")
            });
            return !is_openai_legacy;
        }

        false
    }

    fn extract_prefix_segments(&self, body: &Value) -> Vec<PrefixSegment> {
        extract_openai_chat_segments(body)
    }

    fn block_alignment(&self, _model: &str) -> BlockAlignment {
        BlockAlignment {
            min_cacheable_tokens: self.kv_block_size,
            block_step_tokens: self.kv_block_size,
            max_breakpoints: None,
            uses_explicit_breakpoints: false,
        }
    }

    fn extract_usage(&self, response_body_or_sse: &[u8]) -> Option<CacheUsage> {
        extract_openai_usage(response_body_or_sse)
    }

    fn ttl_seconds(&self, _body: &Value) -> Option<u64> {
        // vLLM APC and SGLang RadixAttention use LRU HBM eviction rather than fixed wall-clock TTL.
        None
    }

    fn cache_breakpoints(
        &self,
        _body: &Value,
        _segments: &[PrefixSegment],
    ) -> Vec<CacheBreakpoint> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn vllm_block_alignment_supports_16_and_64_token_pages() {
        let p16 = VllmProvider::new(16);
        let a16 = p16.block_alignment("Qwen/Qwen3-32B");
        assert_eq!(a16.surviving_tokens(15, &[]), 0);
        assert_eq!(a16.surviving_tokens(50, &[]), 48);

        let p64 = VllmProvider::new(64);
        let a64 = p64.block_alignment("meta-llama/Llama-3.3-70B");
        assert_eq!(a64.surviving_tokens(63, &[]), 0);
        assert_eq!(a64.surviving_tokens(200, &[]), 192);
        assert_eq!(p64.ttl_seconds(&json!({})), None);
    }

    #[test]
    fn extracts_vllm_and_sglang_usage_variants() {
        let provider = VllmProvider::default();

        let body = br#"{
            "id": "cmpl-local-1",
            "usage": {
                "prompt_tokens": 1024,
                "completion_tokens": 42,
                "prompt_tokens_details": {"cached_tokens": 960}
            }
        }"#;
        let u = provider.extract_usage(body).expect("vllm usage");
        assert_eq!(u.total_input_tokens, 1024);
        assert_eq!(u.cache_read_tokens, 960);
        assert_eq!(u.output_tokens, 42);

        let deepseek_compat = br#"{
            "usage": {
                "prompt_tokens": 800,
                "completion_tokens": 20,
                "prompt_cache_hit_tokens": 768
            }
        }"#;
        let u2 = provider
            .extract_usage(deepseek_compat)
            .expect("deepseek/vllm compat usage");
        assert_eq!(u2.cache_read_tokens, 768);
    }
}
