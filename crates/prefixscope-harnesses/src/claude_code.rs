use chrono::{DateTime, Utc};
use prefixscope_core::{CacheBreakpoint, CacheUsage, NormalizedTurn, PrefixSegment, SegmentKind};
use serde_json::{Value, json};

use crate::{AdapterError, LoadWarning, TraceAdapter, trim_line};

const ANTHROPIC_DEFAULT_TTL_SECS: u64 = 300;

/// Adapter for real Claude Code session transcripts (`~/.claude/projects/**/*.jsonl`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeCodeAdapter;

impl TraceAdapter for ClaudeCodeAdapter {
    fn id(&self) -> &'static str {
        "claude-code"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let trimmed = trim_line(first_line);
        if !trimmed.starts_with('{') {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        let Some(ev_type) = val.get("type").and_then(Value::as_str) else {
            return false;
        };

        let known_type = matches!(
            ev_type,
            "user"
                | "assistant"
                | "system"
                | "summary"
                | "progress"
                | "file-history-snapshot"
                | "queue-operation"
        );
        if !known_type {
            return false;
        }

        if val.get("sessionId").is_some()
            || val.get("parentUuid").is_some()
            || val.get("isSidechain").is_some()
            || ev_type == "file-history-snapshot"
            || ev_type == "queue-operation"
        {
            return true;
        }

        if matches!(ev_type, "user" | "assistant")
            && let Some(msg) = val.get("message")
            && msg.get("role").and_then(Value::as_str).is_some()
        {
            return true;
        }

        false
    }

    fn parse_line(&self, line: &str) -> Result<Option<NormalizedTurn>, AdapterError> {
        let trimmed = trim_line(line);
        if trimmed.is_empty() {
            return Ok(None);
        }
        let val: Value = serde_json::from_str(trimmed)?;
        let Some(ev_type) = val.get("type").and_then(Value::as_str) else {
            return Ok(None);
        };

        if ev_type != "assistant" {
            return Ok(None);
        }

        let Some(msg) = val.get("message") else {
            return Ok(None);
        };

        let is_sidechain = val
            .get("isSidechain")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut session_id = extract_session_id(&val);
        if is_sidechain {
            session_id.push_str(":sidechain");
        }
        let timestamp = extract_timestamp(&val);
        let model = msg
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("claude-sonnet-4-5")
            .to_string();
        let usage = msg.get("usage").and_then(extract_claude_usage);
        let content = msg.get("content").cloned().unwrap_or(Value::Null);
        let msg_val = json!({
            "role": msg.get("role").and_then(Value::as_str).unwrap_or("assistant"),
            "content": content,
        });

        let mut segments = Vec::new();
        let has_tools = val.get("tools").is_some_and(|v| !v.is_null());
        let has_system = val.get("system").is_some_and(|v| !v.is_null());
        if let Some(tools) = val.get("tools")
            && !tools.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::Tools,
                "$.tools",
                tools.clone(),
            ));
        }
        if let Some(sys) = val.get("system")
            && !sys.is_null()
        {
            segments.push(PrefixSegment::from_value(
                SegmentKind::System,
                "$.system",
                sys.clone(),
            ));
        }
        segments.push(PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.messages",
            Value::Array(vec![msg_val]),
        ));

        let total_tokens: u64 = segments
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.token_count));
        let breakpoints = build_inferred_breakpoints(usage, &segments, total_tokens);

        Ok(Some(NormalizedTurn {
            turn_index: 0,
            session_id,
            provider: "anthropic".to_string(),
            model,
            timestamp,
            segments,
            cache_breakpoints: breakpoints,
            ttl_seconds: Some(ANTHROPIC_DEFAULT_TTL_SECS),
            usage,
            raw_request: None,
            partial_prefix: !has_tools || !has_system,
            source_file: None,
            source_line: None,
        }))
    }

    fn parse_lines(&self, lines: &[&str]) -> (Vec<NormalizedTurn>, Vec<LoadWarning>) {
        let mut main_turns: Vec<NormalizedTurn> = Vec::new();
        let mut side_turns: Vec<NormalizedTurn> = Vec::new();
        let mut warnings: Vec<LoadWarning> = Vec::new();

        let mut session_id = "claude-code-session".to_string();
        let mut current_system: Option<Value> = None;
        let mut current_tools: Option<Value> = None;
        let mut main_history: Vec<Value> = Vec::new();
        let mut side_history: Vec<Value> = Vec::new();
        let mut main_last_msg_id: Option<String> = None;
        let mut side_last_msg_id: Option<String> = None;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = trim_line(line);
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    warnings.push(LoadWarning {
                        file: std::path::PathBuf::new(),
                        line: idx.saturating_add(1),
                        message: format!("malformed Claude Code JSONL line: {err}"),
                    });
                    continue;
                }
            };

            if let Some(sid) = val
                .get("sessionId")
                .or_else(|| val.get("session_id"))
                .and_then(Value::as_str)
            {
                session_id = sid.to_string();
            }

            if let Some(tools) = val.get("tools")
                && !tools.is_null()
            {
                current_tools = Some(tools.clone());
            }

            let is_sidechain = val
                .get("isSidechain")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let ev_type = val.get("type").and_then(Value::as_str).unwrap_or_default();
            match ev_type {
                "progress" | "file-history-snapshot" | "queue-operation" => {
                    continue;
                }
                "summary" => {
                    // When a compaction summary appears mid-session (after prior messages exist),
                    // replace the chain's history with the summary marker so any subsequent turns
                    // accurately surface destructive compaction (`PS008`). Trailing end-of-session
                    // title summaries produce no subsequent turns and zero false positives.
                    let target_history = if is_sidechain {
                        &mut side_history
                    } else {
                        &mut main_history
                    };
                    if !target_history.is_empty() {
                        let summary_text = val
                            .get("summary")
                            .or_else(|| val.get("content"))
                            .and_then(Value::as_str)
                            .unwrap_or("compacted conversation summary");
                        target_history.clear();
                        target_history.push(json!({
                            "role": "user",
                            "content": format!("<summary>Conversation summary: {summary_text}</summary>"),
                        }));
                    }
                    continue;
                }
                "system" => {
                    if let Some(content) = val
                        .get("content")
                        .or_else(|| val.get("message").and_then(|m| m.get("content")))
                        && !content.is_null()
                    {
                        current_system = Some(content.clone());
                    }
                    continue;
                }
                "user" => {
                    if let Some(msg) = val.get("message") {
                        let normalized_msg = json!({
                            "role": msg.get("role").and_then(Value::as_str).unwrap_or("user"),
                            "content": msg.get("content").cloned().unwrap_or(Value::Null),
                        });
                        if is_sidechain {
                            side_history.push(normalized_msg);
                        } else {
                            main_history.push(normalized_msg);
                        }
                    }
                }
                "assistant" => {
                    let Some(msg) = val.get("message") else {
                        continue;
                    };
                    let msg_id = msg.get("id").and_then(Value::as_str).map(str::to_string);
                    let usage = msg.get("usage").and_then(extract_claude_usage);
                    let model = msg
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("claude-sonnet-4-5")
                        .to_string();
                    let timestamp = extract_timestamp(&val);

                    let (turns_ref, history_ref, last_id_ref, turn_sid) = if is_sidechain {
                        (
                            &mut side_turns,
                            &mut side_history,
                            &mut side_last_msg_id,
                            format!("{session_id}:sidechain"),
                        )
                    } else {
                        (
                            &mut main_turns,
                            &mut main_history,
                            &mut main_last_msg_id,
                            session_id.clone(),
                        )
                    };

                    // Claude Code sometimes emits multiple chunk lines with the same assistant message id.
                    if let Some(ref cur_id) = msg_id
                        && last_id_ref.as_deref() == Some(cur_id.as_str())
                        && let Some(prev_turn) = turns_ref.last_mut()
                    {
                        if usage.is_some() {
                            prev_turn.usage = usage;
                        }
                        if let Some(last_hist) = history_ref.last_mut() {
                            merge_assistant_content(last_hist, msg.get("content"));
                        }
                        continue;
                    }

                    let mut segments = Vec::new();
                    if let Some(tools) = &current_tools {
                        segments.push(PrefixSegment::from_value(
                            SegmentKind::Tools,
                            "$.tools",
                            tools.clone(),
                        ));
                    }
                    if let Some(sys) = &current_system {
                        segments.push(PrefixSegment::from_value(
                            SegmentKind::System,
                            "$.system",
                            sys.clone(),
                        ));
                    }
                    if !history_ref.is_empty() {
                        segments.push(PrefixSegment::from_value(
                            SegmentKind::Messages,
                            "$.messages",
                            Value::Array(history_ref.clone()),
                        ));
                    } else {
                        segments.push(PrefixSegment::from_value(
                            SegmentKind::Messages,
                            "$.messages",
                            Value::Array(vec![json!({
                                "role": "assistant",
                                "content": msg.get("content").cloned().unwrap_or(Value::Null),
                            })]),
                        ));
                    }

                    let total_tokens: u64 = segments
                        .iter()
                        .fold(0u64, |acc, s| acc.saturating_add(s.token_count));
                    let breakpoints = build_inferred_breakpoints(usage, &segments, total_tokens);

                    turns_ref.push(NormalizedTurn {
                        turn_index: turns_ref.len(),
                        session_id: turn_sid,
                        provider: "anthropic".to_string(),
                        model,
                        timestamp,
                        segments,
                        cache_breakpoints: breakpoints,
                        ttl_seconds: Some(ANTHROPIC_DEFAULT_TTL_SECS),
                        usage,
                        raw_request: None,
                        partial_prefix: current_tools.is_none() || current_system.is_none(),
                        source_file: None,
                        source_line: Some(idx.saturating_add(1)),
                    });

                    // Append assistant response to conversation history for subsequent turns.
                    history_ref.push(json!({
                        "role": msg.get("role").and_then(Value::as_str).unwrap_or("assistant"),
                        "content": msg.get("content").cloned().unwrap_or(Value::Null),
                    }));
                    *last_id_ref = msg_id;
                }
                _ => {}
            }
        }

        main_turns.append(&mut side_turns);
        (main_turns, warnings)
    }
}

fn extract_session_id(val: &Value) -> String {
    val.get("sessionId")
        .or_else(|| val.get("session_id"))
        .and_then(Value::as_str)
        .unwrap_or("claude-code-session")
        .to_string()
}

fn extract_timestamp(val: &Value) -> DateTime<Utc> {
    if let Some(ts_str) = val.get("timestamp").and_then(Value::as_str)
        && let Ok(dt) = DateTime::parse_from_rfc3339(ts_str)
    {
        return dt.with_timezone(&Utc);
    }
    if let Some(ms) = val.get("timestamp").and_then(Value::as_i64)
        && let Some(dt) = DateTime::from_timestamp_millis(ms)
    {
        return dt;
    }
    DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now)
}

fn extract_claude_usage(u: &Value) -> Option<CacheUsage> {
    let input = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
    let write = u
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let read = u
        .get("cache_read_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);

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

fn build_inferred_breakpoints(
    usage: Option<CacheUsage>,
    segments: &[PrefixSegment],
    total_tokens: u64,
) -> Vec<CacheBreakpoint> {
    let caching_active = usage.is_some_and(|u| u.cache_read_tokens > 0 || u.cache_write_tokens > 0);
    if !caching_active || total_tokens == 0 {
        return Vec::new();
    }
    let kind = segments.last().map_or(SegmentKind::Messages, |s| s.kind);
    vec![CacheBreakpoint {
        segment_kind: kind,
        json_path: "$.cache_control".to_string(),
        token_offset: total_tokens,
        ttl_seconds: Some(ANTHROPIC_DEFAULT_TTL_SECS),
        inferred: true,
    }]
}

fn merge_assistant_content(target: &mut Value, extra: Option<&Value>) {
    let Some(extra_val) = extra else {
        return;
    };
    if let (Some(Value::Array(dst)), Value::Array(src)) = (target.get_mut("content"), extra_val) {
        dst.extend(src.iter().cloned());
    }
}
