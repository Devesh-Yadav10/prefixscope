use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{preserve_order_json_string, sha256_hex};
use crate::tokenizer::estimate_tokens;

/// Logical section of an LLM prompt prefix in provider evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    Tools,
    System,
    Messages,
    Metadata,
}

impl fmt::Display for SegmentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tools => f.write_str("tools"),
            Self::System => f.write_str("system"),
            Self::Messages => f.write_str("messages"),
            Self::Metadata => f.write_str("metadata"),
        }
    }
}

/// One ordered segment of a request's KV-cache prefix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefixSegment {
    pub kind: SegmentKind,
    /// JSON path of this segment in the original request payload (e.g. "$.tools", "$.system", "$.messages").
    pub json_path: String,
    /// Structured JSON value preserving wire key order for recursive diffing.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub value: Value,
    /// Exact serialized JSON bytes preserving wire key order and message text.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub canonical_bytes: String,
    /// Estimated token count for this segment.
    pub token_count: u64,
    /// SHA-256 hex digest of `canonical_bytes` (supports fast equality checks and `--hash-only` traces).
    pub sha256: String,
    /// Per-element SHA-256 hex digests when this segment represents an array (`messages` or `tools`),
    /// enabling exact mutation (`PS005`) and compaction (`PS008`) detection in `--hash-only` mode
    /// without storing any prompt text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub item_hashes: Vec<String>,
    /// Base array index offset when a JSON array (such as OpenAI `messages`) is split into
    /// leading system messages and remaining conversation messages.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub array_index_offset: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl PrefixSegment {
    /// Builds a `PrefixSegment` from a JSON value while preserving wire key order and message text byte-for-byte.
    #[must_use]
    pub fn from_value(kind: SegmentKind, json_path: impl Into<String>, value: Value) -> Self {
        Self::from_value_with_offset(kind, json_path, value, 0)
    }

    /// Builds a `PrefixSegment` with an explicit base array index offset for JSON path reporting.
    #[must_use]
    pub fn from_value_with_offset(
        kind: SegmentKind,
        json_path: impl Into<String>,
        value: Value,
        array_index_offset: usize,
    ) -> Self {
        let canonical_bytes = preserve_order_json_string(&value);
        let token_count = estimate_tokens(&canonical_bytes);
        let sha256 = sha256_hex(canonical_bytes.as_bytes());
        let item_hashes = if matches!(kind, SegmentKind::Messages | SegmentKind::Tools)
            && let Value::Array(items) = &value
        {
            items
                .iter()
                .map(|item| sha256_hex(preserve_order_json_string(item).as_bytes()))
                .collect()
        } else {
            Vec::new()
        };
        Self {
            kind,
            json_path: json_path.into(),
            value,
            canonical_bytes,
            token_count,
            sha256,
            item_hashes,
            array_index_offset,
        }
    }
}

/// An explicit prompt cache breakpoint (such as Anthropic `cache_control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheBreakpoint {
    pub segment_kind: SegmentKind,
    pub json_path: String,
    /// Cumulative estimated token offset up to and including this breakpoint.
    pub token_offset: u64,
    /// Breakpoint-specific TTL in seconds (e.g., 300 for 5m, 3600 for 1h).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    /// True when inferred from passive transcript usage rather than observed explicitly in a wire request.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inferred: bool,
}

/// Provider-specific KV-cache block alignment and breakpoint semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockAlignment {
    /// Minimum cumulative tokens required before a prefix can be cached.
    pub min_cacheable_tokens: u64,
    /// Incremental KV block step size in tokens (e.g. 128 for OpenAI, 16/64 for vLLM, 1 for breakpoint-based).
    pub block_step_tokens: u64,
    /// Maximum number of explicit breakpoints allowed (e.g. Some(4) for Anthropic).
    #[serde(default)]
    pub max_breakpoints: Option<usize>,
    /// True when the provider requires explicit cache breakpoints to activate caching (e.g. Anthropic).
    #[serde(default)]
    pub uses_explicit_breakpoints: bool,
}

impl BlockAlignment {
    /// Computes how many prefix tokens can be cached under this alignment given a raw token count
    /// and optional explicit breakpoints.
    #[must_use]
    pub fn align_tokens(&self, tokens: u64, breakpoints: &[CacheBreakpoint]) -> u64 {
        if self.uses_explicit_breakpoints {
            let limit = self.max_breakpoints.unwrap_or(breakpoints.len());
            return breakpoints
                .iter()
                .take(limit)
                .filter(|bp| {
                    bp.token_offset >= self.min_cacheable_tokens && bp.token_offset <= tokens
                })
                .map(|bp| bp.token_offset)
                .max()
                .unwrap_or(0);
        }

        if tokens < self.min_cacheable_tokens {
            return 0;
        }
        if self.block_step_tokens <= 1 {
            return tokens;
        }
        let extra = tokens.saturating_sub(self.min_cacheable_tokens);
        let aligned_extra = (extra / self.block_step_tokens).saturating_mul(self.block_step_tokens);
        self.min_cacheable_tokens.saturating_add(aligned_extra)
    }

    /// Computes total cacheable tokens from a turn's prefix under this alignment.
    #[must_use]
    pub fn cacheable_tokens(&self, total_tokens: u64, breakpoints: &[CacheBreakpoint]) -> u64 {
        self.align_tokens(total_tokens, breakpoints)
    }

    /// Computes surviving KV-cached tokens on turn `t` given `matched_prefix_tokens` and `t-1`'s breakpoints.
    #[must_use]
    pub fn surviving_tokens(
        &self,
        matched_prefix_tokens: u64,
        prev_breakpoints: &[CacheBreakpoint],
    ) -> u64 {
        self.align_tokens(matched_prefix_tokens, prev_breakpoints)
    }
}

/// Provider-agnostic normalized token usage reported by an LLM response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheUsage {
    /// Total input/prompt tokens processed (uncached + cache_read + cache_write).
    pub total_input_tokens: u64,
    /// Input tokens served directly from KV cache.
    pub cache_read_tokens: u64,
    /// Input tokens newly written into explicit KV cache (e.g. Anthropic `cache_creation_input_tokens`).
    pub cache_write_tokens: u64,
    /// Output/completion tokens generated.
    pub output_tokens: u64,
}

impl CacheUsage {
    /// Number of input tokens billed at standard uncached input price.
    #[must_use]
    pub fn uncached_input_tokens(&self) -> u64 {
        self.total_input_tokens
            .saturating_sub(self.cache_read_tokens)
            .saturating_sub(self.cache_write_tokens)
    }

    /// Actual cache hit rate (`cache_read_tokens / total_input_tokens`) clamped to `[0.0, 1.0]`.
    #[must_use]
    pub fn hit_rate(&self) -> f64 {
        if self.total_input_tokens == 0 {
            return 0.0;
        }
        (self.cache_read_tokens as f64 / self.total_input_tokens as f64).clamp(0.0, 1.0)
    }
}

/// Normalized representation of one turn in a multi-turn LLM agent session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedTurn {
    pub turn_index: usize,
    pub session_id: String,
    pub provider: String,
    pub model: String,
    pub timestamp: DateTime<Utc>,
    /// Ordered prefix segments extracted by `ProviderSpec`.
    pub segments: Vec<PrefixSegment>,
    /// Explicit cache breakpoints extracted from the request (if any).
    #[serde(default)]
    pub cache_breakpoints: Vec<CacheBreakpoint>,
    /// Effective cache TTL in seconds (if applicable for this provider/request).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    /// Actual response token usage (when available).
    #[serde(default)]
    pub usage: Option<CacheUsage>,
    /// Original request payload (omitted in `--hash-only` mode).
    #[serde(default)]
    pub raw_request: Option<Value>,
    /// True when reconstructed from a passive transcript missing hidden system prompt/tools.
    #[serde(default, skip_serializing_if = "is_false")]
    pub partial_prefix: bool,
    /// Optional relative source file path for accurate SARIF reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Optional 1-indexed source line number in the trace file for accurate SARIF reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<usize>,
}

impl NormalizedTurn {
    /// Total estimated prompt tokens across all prefix segments (saturating against overflow).
    #[must_use]
    pub fn total_tokens(&self) -> u64 {
        self.segments
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.token_count))
    }

    /// Returns the first segment matching `kind`, if present.
    #[must_use]
    pub fn segment(&self, kind: SegmentKind) -> Option<&PrefixSegment> {
        self.segments.iter().find(|s| s.kind == kind)
    }
}

/// Exact location of the first cache-breaking divergence between turn `t-1` and turn `t`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergencePoint {
    /// Byte offset across concatenated serialized prefix segments where the first difference begins.
    pub byte_offset: usize,
    /// Estimated token offset from start of prompt where divergence begins.
    pub token_offset: u64,
    /// Exact JSON path of the diverging node (e.g. "$.system", "$.tools[1].input_schema.properties", "$.messages[2].content").
    pub json_path: String,
    /// Prefix segment in which divergence occurred.
    pub segment_kind: SegmentKind,
    /// Context snippet from turn `t-1` surrounding the divergence.
    pub before_snippet: String,
    /// Context snippet from turn `t` surrounding the divergence.
    pub after_snippet: String,
}

/// Cost breakdown and cache waste estimate for a single turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CostEstimate {
    /// Estimated input cost for this turn in USD.
    pub estimated_input_usd: f64,
    /// Estimated USD wasted due to busted KV-cache tokens on this turn.
    pub wasted_usd: f64,
    /// Estimated USD saved by KV-cache hits on this turn.
    pub saved_usd: f64,
}

/// Severity level for cache rule findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => f.write_str("info"),
            Self::Warning => f.write_str("warning"),
            Self::Error => f.write_str("error"),
        }
    }
}

/// Actionable root-cause finding emitted by a `CacheRule` (`PS001`..`PS008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFinding {
    pub rule_code: String,
    pub rule_name: String,
    pub severity: Severity,
    pub json_path: String,
    pub explanation: String,
    pub remediation: String,
    pub estimated_wasted_tokens: u64,
}

/// Per-turn KV-cache diff, block survival, cost, and rule findings report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnReport {
    pub turn_index: usize,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub elapsed_since_prev_seconds: Option<u64>,
    pub ttl_expired: bool,
    pub prev_total_tokens: u64,
    pub curr_total_tokens: u64,
    pub prev_cacheable_tokens: u64,
    pub matched_prefix_tokens: u64,
    pub survived_cached_tokens: u64,
    pub busted_tokens: u64,
    /// Maximum hit rate achievable on this turn had the prior cacheable prefix stayed intact.
    pub potential_hit_rate: f64,
    /// Simulated hit rate predicted from KV block survival (`survived_cached_tokens / curr_total_tokens`).
    pub expected_hit_rate: f64,
    /// Provider-reported actual hit rate (`cache_read_tokens / total_input_tokens`) when usage is present.
    #[serde(default)]
    pub actual_hit_rate: Option<f64>,
    #[serde(default)]
    pub divergence: Option<DivergencePoint>,
    pub cost: CostEstimate,
    #[serde(default)]
    pub usage: Option<CacheUsage>,
    #[serde(default)]
    pub findings: Vec<RuleFinding>,
    /// Optional relative source file path propagated from `NormalizedTurn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Optional 1-indexed source line number propagated from `NormalizedTurn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<usize>,
}

/// Aggregated KV-cache report across all turns in a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionReport {
    pub session_id: String,
    pub provider: String,
    pub model: String,
    pub total_turns: usize,
    pub total_input_tokens: u64,
    pub total_survived_cached_tokens: u64,
    pub total_busted_tokens: u64,
    /// Weighted simulated hit rate across repeat turns (excluding cold-start turn 0).
    pub overall_expected_hit_rate: f64,
    /// Weighted actual provider hit rate across repeat turns with usage metadata.
    #[serde(default)]
    pub overall_actual_hit_rate: Option<f64>,
    pub total_estimated_input_usd: f64,
    pub total_wasted_usd: f64,
    pub total_saved_usd: f64,
    pub turns: Vec<TurnReport>,
    pub findings_by_code: BTreeMap<String, usize>,
}
