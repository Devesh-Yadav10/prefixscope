use chrono::{DateTime, Utc};
use prefixscope_core::{CacheBreakpoint, CacheUsage, NormalizedTurn, PrefixSegment, SegmentKind};
use serde_json::{Value, json};

use crate::{AdapterError, LoadWarning, TraceAdapter, trim_line};

/// Adapter for OpenCode session JSON exports (`opencode export`) and OpenCode JSONL message logs.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenCodeAdapter;

impl OpenCodeAdapter {
    /// Parses a whole OpenCode JSON export document (`{"info": {...}, "messages": [...]}`).
    pub fn parse_export_document(
        &self,
        content: &str,
    ) -> Result<Vec<NormalizedTurn>, AdapterError> {
        let doc: Value = serde_json::from_str(trim_line(content))?;
        let Some(messages) = doc.get("messages").and_then(Value::as_array) else {
            return Err(AdapterError::MissingField("messages"));
        };
        let default_session_id = doc
            .get("info")
            .and_then(|i| i.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("opencode-session")
            .to_string();

        let entries: Vec<(Option<usize>, Value)> =
            messages.iter().cloned().map(|v| (Some(1), v)).collect();
        Ok(build_turns_from_entries(&default_session_id, &entries))
    }

    /// Returns true if `content` looks like a complete OpenCode JSON export document.
    #[must_use]
    pub fn is_export_document(content: &str) -> bool {
        let trimmed = trim_line(content);
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return false;
        }
        let Ok(doc) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        doc.get("messages").and_then(Value::as_array).is_some()
            && doc
                .get("info")
                .and_then(|i| i.get("id"))
                .and_then(Value::as_str)
                .is_some()
    }
}

impl TraceAdapter for OpenCodeAdapter {
    fn id(&self) -> &'static str {
        "opencode"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let trimmed = trim_line(first_line);
        if !trimmed.starts_with('{') {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        if val.get("sessionID").is_some()
            && (val.get("parts").is_some()
                || val.get("tokens").is_some()
                || val.get("providerID").is_some()
                || val.get("modelID").is_some())
        {
            return true;
        }
        val.get("info").and_then(|i| i.get("id")).is_some()
            && val.get("messages").and_then(Value::as_array).is_some()
    }

    fn parse_line(&self, line: &str) -> Result<Option<NormalizedTurn>, AdapterError> {
        let trimmed = trim_line(line);
        if trimmed.is_empty() {
            return Ok(None);
        }
        let val: Value = serde_json::from_str(trimmed)?;
        let info = val.get("info").unwrap_or(&val);
        let role = info.get("role").and_then(Value::as_str).unwrap_or("");
        if role != "assistant" {
            return Ok(None);
        }

        let session_id = info
            .get("sessionID")
            .and_then(Value::as_str)
            .unwrap_or("opencode-session")
            .to_string();
        let provider = normalize_provider(
            info.get("providerID")
                .and_then(Value::as_str)
                .unwrap_or("anthropic"),
        );
        let model = info
            .get("modelID")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let timestamp = extract_opencode_timestamp(info);
        let usage = info.get("tokens").and_then(extract_opencode_usage);
        let content = extract_parts_or_content(&val);
        let segments = vec![PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.messages",
            Value::Array(vec![json!({"role": "assistant", "content": content})]),
        )];
        let breakpoints = inferred_breakpoints(&provider, usage, &segments);

        Ok(Some(NormalizedTurn {
            turn_index: 0,
            session_id,
            provider,
            model,
            timestamp,
            segments,
            cache_breakpoints: breakpoints,
            ttl_seconds: Some(300),
            usage,
            raw_request: None,
            partial_prefix: true,
            source_file: None,
            source_line: None,
        }))
    }

    fn parse_lines(&self, lines: &[&str]) -> (Vec<NormalizedTurn>, Vec<LoadWarning>) {
        // Check if this is a single-line JSON export document.
        if lines.len() == 1 && Self::is_export_document(lines[0]) {
            return match self.parse_export_document(lines[0]) {
                Ok(turns) => (turns, Vec::new()),
                Err(err) => (
                    Vec::new(),
                    vec![LoadWarning {
                        file: std::path::PathBuf::new(),
                        line: 1,
                        message: err.to_string(),
                    }],
                ),
            };
        }

        let mut entries: Vec<(Option<usize>, Value)> = Vec::new();
        let mut warnings: Vec<LoadWarning> = Vec::new();
        let mut default_session = "opencode-session".to_string();

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = trim_line(line);
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(val) => {
                    if let Some(sid) = val
                        .get("sessionID")
                        .or_else(|| val.get("info").and_then(|i| i.get("sessionID")))
                        .and_then(Value::as_str)
                    {
                        default_session = sid.to_string();
                    }
                    entries.push((Some(idx.saturating_add(1)), val));
                }
                Err(err) => warnings.push(LoadWarning {
                    file: std::path::PathBuf::new(),
                    line: idx.saturating_add(1),
                    message: format!("malformed OpenCode JSONL line: {err}"),
                }),
            }
        }

        (
            build_turns_from_entries(&default_session, &entries),
            warnings,
        )
    }
}

fn build_turns_from_entries(
    default_session_id: &str,
    entries: &[(Option<usize>, Value)],
) -> Vec<NormalizedTurn> {
    let mut turns = Vec::new();
    let mut history: Vec<Value> = Vec::new();
    let mut system_prompt: Option<Value> = None;

    for (line_no, entry) in entries {
        let info = entry.get("info").unwrap_or(entry);
        let role = info.get("role").and_then(Value::as_str).unwrap_or("");
        let content = extract_parts_or_content(entry);

        if let Some(sys) = info.get("system").or_else(|| entry.get("system"))
            && !sys.is_null()
        {
            system_prompt = Some(sys.clone());
        }

        if role == "user" {
            history.push(json!({"role": "user", "content": content}));
            continue;
        }

        if role == "assistant" {
            let session_id = info
                .get("sessionID")
                .and_then(Value::as_str)
                .unwrap_or(default_session_id)
                .to_string();
            let provider = normalize_provider(
                info.get("providerID")
                    .and_then(Value::as_str)
                    .unwrap_or("anthropic"),
            );
            let model = info
                .get("modelID")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let timestamp = extract_opencode_timestamp(info);
            let usage = info.get("tokens").and_then(extract_opencode_usage);

            let mut segments = Vec::new();
            if let Some(sys) = &system_prompt {
                segments.push(PrefixSegment::from_value(
                    SegmentKind::System,
                    "$.system",
                    sys.clone(),
                ));
            }
            if !history.is_empty() {
                segments.push(PrefixSegment::from_value(
                    SegmentKind::Messages,
                    "$.messages",
                    Value::Array(history.clone()),
                ));
            } else {
                segments.push(PrefixSegment::from_value(
                    SegmentKind::Messages,
                    "$.messages",
                    Value::Array(vec![json!({"role": "assistant", "content": content})]),
                ));
            }

            let breakpoints = inferred_breakpoints(&provider, usage, &segments);

            turns.push(NormalizedTurn {
                turn_index: turns.len(),
                session_id,
                provider,
                model,
                timestamp,
                segments,
                cache_breakpoints: breakpoints,
                ttl_seconds: Some(300),
                usage,
                raw_request: None,
                partial_prefix: true,
                source_file: None,
                source_line: *line_no,
            });

            history.push(json!({"role": "assistant", "content": content}));
        }
    }

    turns
}

fn extract_parts_or_content(entry: &Value) -> Value {
    if let Some(parts) = entry.get("parts") {
        return parts.clone();
    }
    if let Some(content) = entry.get("content") {
        return content.clone();
    }
    Value::Null
}

fn normalize_provider(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "anthropic" | "claude" => "anthropic".to_string(),
        "google" | "gemini" | "vertex" => "gemini".to_string(),
        "vllm" | "sglang" | "ollama" | "local" => "vllm".to_string(),
        _ => "openai".to_string(),
    }
}

fn extract_opencode_usage(tokens: &Value) -> Option<CacheUsage> {
    let input = tokens.get("input").and_then(Value::as_u64).unwrap_or(0);
    let output = tokens.get("output").and_then(Value::as_u64).unwrap_or(0);
    let cache_read = tokens
        .get("cache")
        .and_then(|c| c.get("read"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_write = tokens
        .get("cache")
        .and_then(|c| c.get("write"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    if input == 0 && output == 0 && cache_read == 0 && cache_write == 0 {
        return None;
    }

    // OpenCode reports non-cached `input` separately from `cache.read` + `cache.write`
    // (mirroring Anthropic usage accounting).
    let total_input = input.saturating_add(cache_read).saturating_add(cache_write);
    Some(CacheUsage {
        total_input_tokens: total_input,
        cache_read_tokens: cache_read,
        cache_write_tokens: cache_write,
        output_tokens: output,
    })
}

fn extract_opencode_timestamp(info: &Value) -> DateTime<Utc> {
    if let Some(ms) = info
        .get("time")
        .and_then(|t| t.get("created"))
        .and_then(Value::as_i64)
        && let Some(dt) = DateTime::from_timestamp_millis(ms)
    {
        return dt;
    }
    if let Some(ts) = info.get("timestamp").and_then(Value::as_str)
        && let Ok(dt) = DateTime::parse_from_rfc3339(ts)
    {
        return dt.with_timezone(&Utc);
    }
    DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now)
}

fn inferred_breakpoints(
    provider: &str,
    usage: Option<CacheUsage>,
    segments: &[PrefixSegment],
) -> Vec<CacheBreakpoint> {
    if provider != "anthropic" {
        return Vec::new();
    }
    let active = usage.is_some_and(|u| u.cache_read_tokens > 0 || u.cache_write_tokens > 0);
    let total_tokens: u64 = segments
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.token_count));
    if !active || total_tokens == 0 {
        return Vec::new();
    }
    let kind = segments.last().map_or(SegmentKind::Messages, |s| s.kind);
    vec![CacheBreakpoint {
        segment_kind: kind,
        json_path: "$.cache_control".to_string(),
        token_offset: total_tokens,
        ttl_seconds: Some(300),
        inferred: true,
    }]
}
