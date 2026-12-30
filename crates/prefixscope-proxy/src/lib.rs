pub mod redact;
pub mod server;

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use http::HeaderMap;
use prefixscope_core::{
    NormalizedTurn, PrefixDiffEngine, PrefixSegment, PricingTable, TurnReport,
    canonicalize_tools_only, canonicalize_tools_sorted,
};
use prefixscope_harnesses::raw::truncate_json_path_to_root;
use prefixscope_providers::{ProviderRegistry, build_normalized_turn_with_path};
use prefixscope_rules::{RuleRegistry, TurnDiffContext};
use serde_json::Value;

pub use redact::{
    REDACTED_HEADERS, redact_headers, redact_headers_to_map, scrub_secrets_in_text,
    scrub_secrets_in_value, scrub_segment_secrets,
};
pub use server::{
    MAX_OVERHEAD_SAMPLES, MAX_TAP_BYTES, MAX_TRACKED_SESSIONS, ProxyError, ProxyHandle,
    resolve_upstream_base, start_proxy, validate_request_path,
};

/// Configuration for the transparent streaming HTTP/SSE proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub bind_addr: String,
    pub upstream_url: Option<String>,
    pub stabilize: bool,
    pub sort_tool_array: bool,
    pub hash_only: bool,
    pub trace_out: Option<PathBuf>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8787".to_string(),
            upstream_url: None,
            stabilize: false,
            sort_tool_array: false,
            hash_only: false,
            trace_out: None,
        }
    }
}

/// Request stabilizer middleware (`--stabilize`) that canonicalizes tool definitions without
/// altering message or system prompt text byte-for-byte.
#[derive(Debug, Default, Clone, Copy)]
pub struct Stabilizer {
    pub sort_tool_array: bool,
}

impl Stabilizer {
    #[must_use]
    pub const fn new(sort_tool_array: bool) -> Self {
        Self { sort_tool_array }
    }

    #[must_use]
    pub fn stabilize(&self, body: &Value) -> Value {
        if self.sort_tool_array {
            canonicalize_tools_sorted(body)
        } else {
            canonicalize_tools_only(body)
        }
    }
}

/// Stateful per-request inspector wiring `ProviderRegistry`, `PrefixDiffEngine`, and `RuleRegistry`.
pub struct TurnInspector {
    providers: ProviderRegistry,
    rules: RuleRegistry,
    pricing: PricingTable,
}

impl Default for TurnInspector {
    fn default() -> Self {
        Self {
            providers: ProviderRegistry::default_registry(),
            rules: RuleRegistry::default_registry(),
            pricing: PricingTable::builtin(),
        }
    }
}

/// Input bundle for inspecting a single proxied LLM turn.
#[derive(Debug)]
pub struct InspectRequest<'a> {
    pub path: &'a str,
    pub headers: &'a HeaderMap,
    pub session_id: &'a str,
    pub turn_index: usize,
    pub timestamp: DateTime<Utc>,
    pub request_body: &'a Value,
    pub response_bytes: Option<&'a [u8]>,
    pub prev: Option<&'a NormalizedTurn>,
    pub hash_only: bool,
}

impl TurnInspector {
    /// Detects the provider, normalizes the turn, computes KV-cache diff against `prev`,
    /// and runs all cache rules (`PS001`..`PS008`).
    ///
    /// When `req.hash_only` is enabled, all raw prompt text and private schema keys are stripped
    /// before diffing so neither in-memory `TurnReport`s nor persisted traces ever retain prompt text.
    #[must_use]
    pub fn inspect_turn(&self, req: &InspectRequest<'_>) -> Option<(NormalizedTurn, TurnReport)> {
        let provider = self
            .providers
            .detect(req.path, req.headers, req.request_body)?;
        let mut turn = build_normalized_turn_with_path(
            provider,
            req.turn_index,
            req.session_id,
            req.timestamp,
            Some(req.path),
            req.request_body,
            req.response_bytes,
            !req.hash_only,
        );

        if req.hash_only {
            turn.raw_request = None;
            turn.segments = turn
                .segments
                .into_iter()
                .map(|seg| PrefixSegment {
                    kind: seg.kind,
                    json_path: truncate_json_path_to_root(&seg.json_path),
                    value: Value::Null,
                    canonical_bytes: String::new(),
                    token_count: seg.token_count,
                    sha256: seg.sha256,
                    item_hashes: seg.item_hashes,
                    array_index_offset: seg.array_index_offset,
                })
                .collect();
        }

        let alignment = provider.block_alignment(&turn.model);
        let pricing = self.pricing.lookup(provider.id(), &turn.model);
        let mut report = PrefixDiffEngine::compare_turns(req.prev, &turn, &alignment, &pricing);
        let ctx = TurnDiffContext {
            prev_turn: req.prev,
            curr_turn: &turn,
            diff: &report,
            alignment: &alignment,
        };
        report.findings = self.rules.evaluate(&ctx);
        Some((turn, report))
    }
}
