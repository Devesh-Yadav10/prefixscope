use std::collections::BTreeMap;
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use http::HeaderMap;
use prefixscope_core::{CacheBreakpoint, CacheUsage, NormalizedTurn, PrefixSegment, SegmentKind};
use prefixscope_providers::{ProviderRegistry, extract_model_from_path};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{AdapterError, LoadWarning, TraceAdapter, strip_utf8_bom, trim_line};

/// Canonical schema tag for native `prefixscope` JSONL traces.
pub const SCHEMA_VERSION: &str = "prefixscope-trace-v1";

static PROVIDER_REGISTRY: OnceLock<ProviderRegistry> = OnceLock::new();

fn providers() -> &'static ProviderRegistry {
    PROVIDER_REGISTRY.get_or_init(ProviderRegistry::default_registry)
}

/// Native `prefixscope-trace-v1` JSONL record written by `prefixscope proxy` and golden fixtures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawTraceRecord {
    #[serde(default = "default_schema")]
    pub schema: String,
    pub session_id: String,
    pub turn_index: usize,
    pub timestamp: DateTime<Utc>,
    pub provider: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<PrefixSegment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_breakpoints: Vec<CacheBreakpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<CacheUsage>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub hash_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stabilized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stabilized_diff_eliminated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_divergence_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_overhead_us: Option<u64>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_schema() -> String {
    SCHEMA_VERSION.to_string()
}

fn default_model() -> String {
    "unknown".to_string()
}

/// Truncates a deep JSON path like `$.tools[0].input_schema.properties.secret_key` to its
/// root segment only (`$.tools`) so `--hash-only` mode never leaks private schema field names.
#[must_use]
pub fn truncate_json_path_to_root(path: &str) -> String {
    let trimmed = path.trim();
    if let Some(rest) = trimmed.strip_prefix("$.") {
        let root: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !root.is_empty() {
            return format!("$.{root}");
        }
    }
    "$".to_string()
}

/// Metadata accompanying a `RawTraceRecord` captured by `prefixscope proxy`.
#[derive(Debug, Clone, Default)]
pub struct RawRecordMeta {
    pub path: Option<String>,
    pub redacted_headers: BTreeMap<String, String>,
    pub hash_only: bool,
    pub stabilized: bool,
    pub stabilized_diff_eliminated: Option<bool>,
    pub raw_divergence_path: Option<String>,
    pub proxy_overhead_us: Option<u64>,
}

impl RawTraceRecord {
    /// Builds a serializable `RawTraceRecord` from a `NormalizedTurn`, stripping all raw prompt
    /// bodies, segment text, and deep schema paths when `meta.hash_only` is enabled while retaining
    /// per-item SHA-256 hashes (`item_hashes`) for offline `PS005`/`PS008` detection.
    #[must_use]
    pub fn from_turn(turn: &NormalizedTurn, meta: RawRecordMeta) -> Self {
        let (request, segments, raw_divergence_path) = if meta.hash_only {
            let stripped = turn
                .segments
                .iter()
                .map(|seg| PrefixSegment {
                    kind: seg.kind,
                    json_path: truncate_json_path_to_root(&seg.json_path),
                    value: Value::Null,
                    canonical_bytes: String::new(),
                    token_count: seg.token_count,
                    sha256: seg.sha256.clone(),
                    item_hashes: seg.item_hashes.clone(),
                    array_index_offset: seg.array_index_offset,
                })
                .collect();
            let safe_div_path = meta
                .raw_divergence_path
                .as_deref()
                .map(truncate_json_path_to_root);
            (None, stripped, safe_div_path)
        } else {
            (
                turn.raw_request.clone(),
                turn.segments.clone(),
                meta.raw_divergence_path,
            )
        };

        Self {
            schema: SCHEMA_VERSION.to_string(),
            session_id: turn.session_id.clone(),
            turn_index: turn.turn_index,
            timestamp: turn.timestamp,
            provider: turn.provider.clone(),
            model: turn.model.clone(),
            path: meta.path,
            headers: meta.redacted_headers,
            request,
            segments,
            cache_breakpoints: turn.cache_breakpoints.clone(),
            ttl_seconds: turn.ttl_seconds,
            usage: turn.usage,
            hash_only: meta.hash_only,
            stabilized: meta.stabilized,
            stabilized_diff_eliminated: meta.stabilized_diff_eliminated,
            raw_divergence_path,
            proxy_overhead_us: meta.proxy_overhead_us,
        }
    }

    /// Converts this trace record into a `NormalizedTurn`, deriving prefix segments and breakpoints
    /// from `request` when `segments` were not precomputed on disk.
    #[must_use]
    pub fn into_normalized_turn(self) -> NormalizedTurn {
        // Fast path: hash-only or pre-segmented trace without raw request payload.
        if self.request.is_none() && !self.segments.is_empty() {
            let model = if self.model == "unknown" || self.model.is_empty() {
                self.path
                    .as_deref()
                    .and_then(extract_model_from_path)
                    .unwrap_or_else(|| "unknown".to_string())
            } else {
                self.model
            };
            return NormalizedTurn {
                turn_index: self.turn_index,
                session_id: self.session_id,
                provider: self.provider,
                model,
                timestamp: self.timestamp,
                segments: self.segments,
                cache_breakpoints: self.cache_breakpoints,
                ttl_seconds: self.ttl_seconds,
                usage: self.usage,
                raw_request: None,
                partial_prefix: false,
                source_file: None,
                source_line: None,
            };
        }

        let reg = providers();
        let path_str = self.path.as_deref().unwrap_or("");
        let empty_headers = HeaderMap::new();

        let provider_spec = reg.get(&self.provider).or_else(|| {
            self.request
                .as_ref()
                .and_then(|req| reg.detect(path_str, &empty_headers, req))
        });

        let model = if self.model == "unknown" || self.model.is_empty() {
            self.request
                .as_ref()
                .and_then(|r| r.get("model"))
                .and_then(Value::as_str)
                .filter(|m| !m.trim().is_empty())
                .map(str::to_string)
                .or_else(|| extract_model_from_path(path_str))
                .unwrap_or_else(|| "unknown".to_string())
        } else {
            self.model
        };

        let mut segments = self.segments;
        let mut cache_breakpoints = self.cache_breakpoints;
        let mut ttl_seconds = self.ttl_seconds;

        if segments.is_empty()
            && let Some(req) = &self.request
        {
            if let Some(spec) = provider_spec {
                segments = spec.extract_prefix_segments(req);
                if cache_breakpoints.is_empty() {
                    cache_breakpoints = spec.cache_breakpoints(req, &segments);
                }
                if ttl_seconds.is_none() {
                    ttl_seconds = spec.ttl_seconds(req);
                }
            } else {
                segments = fallback_extract_segments(req);
            }
        } else if !self.hash_only
            && let Some(req) = &self.request
            && let Some(spec) = provider_spec
        {
            if cache_breakpoints.is_empty() {
                cache_breakpoints = spec.cache_breakpoints(req, &segments);
            }
            if ttl_seconds.is_none() {
                ttl_seconds = spec.ttl_seconds(req);
            }
        }

        let provider_id = provider_spec
            .map(|p| p.id().to_string())
            .unwrap_or(self.provider);

        NormalizedTurn {
            turn_index: self.turn_index,
            session_id: self.session_id,
            provider: provider_id,
            model,
            timestamp: self.timestamp,
            segments,
            cache_breakpoints,
            ttl_seconds,
            usage: self.usage,
            raw_request: if self.hash_only { None } else { self.request },
            partial_prefix: false,
            source_file: None,
            source_line: None,
        }
    }
}

/// Borrowed deserialization target for high-throughput parallel JSONL scanning
/// (skips unused fields like `schema` and `headers` without heap allocation).
#[derive(Deserialize)]
struct FastTraceRecord<'a> {
    #[serde(borrow)]
    session_id: std::borrow::Cow<'a, str>,
    turn_index: usize,
    #[serde(deserialize_with = "deserialize_fast_utc")]
    timestamp: DateTime<Utc>,
    #[serde(borrow)]
    provider: std::borrow::Cow<'a, str>,
    #[serde(default = "default_model_cow", borrow)]
    model: std::borrow::Cow<'a, str>,
    #[serde(default, borrow)]
    path: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    request: Option<Value>,
    #[serde(default)]
    segments: Vec<PrefixSegment>,
    #[serde(default)]
    cache_breakpoints: Vec<CacheBreakpoint>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    usage: Option<CacheUsage>,
    #[serde(default)]
    hash_only: bool,
}

fn deserialize_fast_utc<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: std::borrow::Cow<'de, str> = serde::Deserialize::deserialize(deserializer)?;
    let b = s.as_bytes();
    // Fast path for canonical UTC RFC3339 `"YYYY-MM-DDTHH:MM:SSZ"` (20 ASCII bytes).
    if b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (
            parse_4_digits(&b[0..4]),
            parse_2_digits(&b[5..7]),
            parse_2_digits(&b[8..10]),
            parse_2_digits(&b[11..13]),
            parse_2_digits(&b[14..16]),
            parse_2_digits(&b[17..19]),
        )
        && let Some(date) = chrono::NaiveDate::from_ymd_opt(y as i32, mo, d)
        && let Some(dt) = date.and_hms_opt(h, mi, se)
    {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc));
    }
    DateTime::parse_from_rfc3339(&s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(serde::de::Error::custom)
}

#[inline]
fn parse_2_digits(b: &[u8]) -> Option<u32> {
    let d0 = b[0].wrapping_sub(b'0');
    let d1 = b[1].wrapping_sub(b'0');
    if d0 < 10 && d1 < 10 {
        Some((d0 as u32) * 10 + (d1 as u32))
    } else {
        None
    }
}

#[inline]
fn parse_4_digits(b: &[u8]) -> Option<u32> {
    let hi = parse_2_digits(&b[0..2])?;
    let lo = parse_2_digits(&b[2..4])?;
    Some(hi * 100 + lo)
}

fn default_model_cow<'a>() -> std::borrow::Cow<'a, str> {
    std::borrow::Cow::Borrowed("unknown")
}

impl FastTraceRecord<'_> {
    fn into_normalized_turn(self, source_line: usize) -> NormalizedTurn {
        if self.request.is_none() && !self.segments.is_empty() {
            let model = if self.model == "unknown" || self.model.is_empty() {
                self.path
                    .as_deref()
                    .and_then(extract_model_from_path)
                    .unwrap_or_else(|| "unknown".to_string())
            } else {
                self.model.into_owned()
            };
            return NormalizedTurn {
                turn_index: self.turn_index,
                session_id: self.session_id.into_owned(),
                provider: self.provider.into_owned(),
                model,
                timestamp: self.timestamp,
                segments: self.segments,
                cache_breakpoints: self.cache_breakpoints,
                ttl_seconds: self.ttl_seconds,
                usage: self.usage,
                raw_request: None,
                partial_prefix: false,
                source_file: None,
                source_line: Some(source_line),
            };
        }

        let mut turn = RawTraceRecord {
            schema: String::new(),
            session_id: self.session_id.into_owned(),
            turn_index: self.turn_index,
            timestamp: self.timestamp,
            provider: self.provider.into_owned(),
            model: self.model.into_owned(),
            path: self.path.map(std::borrow::Cow::into_owned),
            headers: BTreeMap::new(),
            request: self.request,
            segments: self.segments,
            cache_breakpoints: self.cache_breakpoints,
            ttl_seconds: self.ttl_seconds,
            usage: self.usage,
            hash_only: self.hash_only,
            stabilized: false,
            stabilized_diff_eliminated: None,
            raw_divergence_path: None,
            proxy_overhead_us: None,
        }
        .into_normalized_turn();
        turn.source_line = Some(source_line);
        turn
    }
}

struct ChunkParseResult {
    groups: Vec<Vec<NormalizedTurn>>,
    warnings: Vec<(usize, String)>,
    lines: usize,
}

impl RawTraceAdapter {
    /// Splits a raw JSONL byte buffer into newline-aligned parallel chunk ranges and parses
    /// each chunk independently into per-chunk session groups with exact 1-indexed line tracking.
    #[must_use]
    pub fn parse_bytes_parallel_grouped(
        raw: &[u8],
    ) -> (Vec<Vec<NormalizedTurn>>, Vec<LoadWarning>, usize) {
        let raw = strip_utf8_bom(raw);
        if raw.is_empty() {
            return (Vec::new(), Vec::new(), 0);
        }

        let num_chunks = rayon::current_num_threads().max(2);
        let chunk_target = (raw.len() / num_chunks).max(32 * 1024);

        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(num_chunks + 1);
        let mut start = 0usize;
        while start < raw.len() {
            let approx_end = start.saturating_add(chunk_target).min(raw.len());
            let end = if approx_end >= raw.len() {
                raw.len()
            } else {
                match raw[approx_end..].iter().position(|&b| b == b'\n') {
                    Some(rel) => approx_end + rel + 1,
                    None => raw.len(),
                }
            };
            ranges.push((start, end));
            start = end;
        }

        let chunk_results: Vec<ChunkParseResult> = ranges
            .into_par_iter()
            .map(|(s, e)| {
                let slice = &raw[s..e];
                // Strip one trailing newline that terminates this chunk so `.split(b'\n')`
                // produces exact 1:1 physical line numbers (including interior blank lines).
                let content = slice.strip_suffix(b"\n").unwrap_or(slice);
                let mut local_groups: Vec<Vec<NormalizedTurn>> = Vec::with_capacity(64);
                let mut local_warns: Vec<(usize, String)> = Vec::new();
                let mut local_lines = 0usize;

                if !slice.is_empty() {
                    for raw_line in content.split(|&b| b == b'\n') {
                        local_lines = local_lines.saturating_add(1);
                        let trimmed = trim_ascii_bytes(strip_utf8_bom(raw_line));
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_slice::<FastTraceRecord<'_>>(trimmed) {
                            Ok(rec) => {
                                let turn = rec.into_normalized_turn(local_lines);
                                if let Some(last) = local_groups.last_mut()
                                    && last[0].session_id == turn.session_id
                                {
                                    last.push(turn);
                                } else {
                                    local_groups.push(vec![turn]);
                                }
                            }
                            Err(err) => local_warns.push((local_lines, err.to_string())),
                        }
                    }
                }
                ChunkParseResult {
                    groups: local_groups,
                    warnings: local_warns,
                    lines: local_lines,
                }
            })
            .collect();

        let total_groups: usize = chunk_results.iter().map(|c| c.groups.len()).sum();
        let total_lines: usize = chunk_results
            .iter()
            .fold(0usize, |acc, c| acc.saturating_add(c.lines));
        let mut merged: Vec<Vec<NormalizedTurn>> = Vec::with_capacity(total_groups);
        let mut warnings = Vec::new();
        let mut line_offset = 0usize;

        for chunk in chunk_results {
            for mut g in chunk.groups {
                for t in &mut g {
                    if let Some(rel) = t.source_line {
                        t.source_line = Some(line_offset.saturating_add(rel));
                    }
                }
                if let Some(prev) = merged.last_mut()
                    && prev[0].session_id == g[0].session_id
                {
                    prev.append(&mut g);
                } else {
                    merged.push(g);
                }
            }
            for (rel_line, message) in chunk.warnings {
                warnings.push(LoadWarning {
                    file: std::path::PathBuf::new(),
                    line: line_offset.saturating_add(rel_line),
                    message,
                });
            }
            line_offset = line_offset.saturating_add(chunk.lines);
        }

        (merged, warnings, total_lines)
    }

    /// Parses a large native `prefixscope-trace-v1` byte buffer in parallel by partitioning
    /// on newline boundaries across all available `rayon` worker threads.
    #[must_use]
    pub fn parse_bytes_parallel(raw: &[u8]) -> (Vec<NormalizedTurn>, Vec<LoadWarning>, usize) {
        let (groups, warnings, total_lines) = Self::parse_bytes_parallel_grouped(raw);
        let total_turns: usize = groups.iter().map(Vec::len).sum();
        let mut turns = Vec::with_capacity(total_turns);
        for mut g in groups {
            turns.append(&mut g);
        }
        (turns, warnings, total_lines)
    }
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn fallback_extract_segments(req: &Value) -> Vec<PrefixSegment> {
    let mut segs = Vec::new();
    if let Some(tools) = req.get("tools")
        && !tools.is_null()
    {
        segs.push(PrefixSegment::from_value(
            SegmentKind::Tools,
            "$.tools",
            tools.clone(),
        ));
    }
    if let Some(system) = req.get("system")
        && !system.is_null()
    {
        segs.push(PrefixSegment::from_value(
            SegmentKind::System,
            "$.system",
            system.clone(),
        ));
    }
    if let Some(messages) = req.get("messages")
        && !messages.is_null()
    {
        segs.push(PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.messages",
            messages.clone(),
        ));
    }
    segs
}

/// Adapter for native `prefixscope-trace-v1` `.jsonl` trace recordings.
#[derive(Debug, Default, Clone, Copy)]
pub struct RawTraceAdapter;

impl TraceAdapter for RawTraceAdapter {
    fn id(&self) -> &'static str {
        "prefixscope-jsonl"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let trimmed = trim_line(first_line);
        if !trimmed.starts_with('{') {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        if val
            .get("schema")
            .and_then(Value::as_str)
            .is_some_and(|s| s == SCHEMA_VERSION || s.starts_with("prefixscope-trace"))
        {
            return true;
        }
        val.get("turn_index").is_some()
            && val.get("provider").is_some()
            && (val.get("request").is_some() || val.get("segments").is_some())
    }

    fn parse_line(&self, line: &str) -> Result<Option<NormalizedTurn>, AdapterError> {
        let trimmed = trim_line(line);
        if trimmed.is_empty() {
            return Ok(None);
        }
        let record: RawTraceRecord = serde_json::from_str(trimmed)?;
        Ok(Some(record.into_normalized_turn()))
    }

    /// Parallelizes native JSONL line parsing across CPU cores via `rayon`.
    fn parse_lines(&self, lines: &[&str]) -> (Vec<NormalizedTurn>, Vec<LoadWarning>) {
        let results: Vec<(usize, Result<Option<NormalizedTurn>, AdapterError>)> =
            if lines.len() >= 32 {
                lines
                    .par_iter()
                    .enumerate()
                    .map(|(idx, line)| (idx.saturating_add(1), self.parse_line(line)))
                    .collect()
            } else {
                lines
                    .iter()
                    .enumerate()
                    .map(|(idx, line)| (idx.saturating_add(1), self.parse_line(line)))
                    .collect()
            };

        let mut turns = Vec::with_capacity(results.len());
        let mut warnings = Vec::new();
        for (line_num, res) in results {
            match res {
                Ok(Some(mut turn)) => {
                    turn.source_line = Some(line_num);
                    turns.push(turn);
                }
                Ok(None) => {}
                Err(err) => warnings.push(LoadWarning {
                    file: std::path::PathBuf::new(),
                    line: line_num,
                    message: err.to_string(),
                }),
            }
        }
        (turns, warnings)
    }
}
