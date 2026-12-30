use chrono::{DateTime, Utc};
use prefixscope_core::{CacheUsage, NormalizedTurn, PrefixSegment, SegmentKind};
use serde_json::{Value, json};

use crate::{AdapterError, LoadWarning, TraceAdapter, trim_line};

const CODEX_DEFAULT_TTL_SECS: u64 = 300;

/// Adapter for OpenAI Codex CLI session rollouts (`~/.codex/sessions/**/*.jsonl`)
/// and `codex exec --json` event streams.
#[derive(Debug, Default, Clone, Copy)]
pub struct CodexAdapter;

impl TraceAdapter for CodexAdapter {
    fn id(&self) -> &'static str {
        "codex"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let trimmed = trim_line(first_line);
        if !trimmed.starts_with('{') {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        if let Some(ev_type) = val.get("type").and_then(Value::as_str)
            && matches!(
                ev_type,
                "session_meta"
                    | "turn_context"
                    | "response_item"
                    | "event_msg"
                    | "thread.started"
                    | "turn.started"
                    | "turn.completed"
                    | "item.started"
                    | "item.completed"
            )
        {
            return true;
        }
        val.get("instructions").is_some()
            && val.get("id").is_some()
            && val.get("timestamp").is_some()
    }

    fn parse_line(&self, line: &str) -> Result<Option<NormalizedTurn>, AdapterError> {
        let trimmed = trim_line(line);
        if trimmed.is_empty() {
            return Ok(None);
        }
        let val: Value = serde_json::from_str(trimmed)?;
        let ev_type = val.get("type").and_then(Value::as_str).unwrap_or_default();

        match ev_type {
            "event_msg" => {
                let payload = val.get("payload").unwrap_or(&Value::Null);
                if payload.get("type").and_then(Value::as_str) == Some("token_count")
                    && let Some(usage) = extract_codex_token_count_usage(payload)
                {
                    return Ok(Some(NormalizedTurn {
                        turn_index: 0,
                        session_id: extract_session_id(&val),
                        provider: "openai".to_string(),
                        model: extract_model(&val).unwrap_or_else(|| "gpt-5-codex".to_string()),
                        timestamp: extract_timestamp(&val),
                        segments: Vec::new(),
                        cache_breakpoints: Vec::new(),
                        ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                        usage: Some(usage),
                        raw_request: None,
                        partial_prefix: false,
                        source_file: None,
                        source_line: None,
                    }));
                }
                Ok(None)
            }
            "turn.completed" => {
                let usage = val.get("usage").and_then(extract_usage_obj);
                Ok(Some(NormalizedTurn {
                    turn_index: 0,
                    session_id: extract_session_id(&val),
                    provider: "openai".to_string(),
                    model: extract_model(&val).unwrap_or_else(|| "gpt-5-codex".to_string()),
                    timestamp: extract_timestamp(&val),
                    segments: Vec::new(),
                    cache_breakpoints: Vec::new(),
                    ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                    usage,
                    raw_request: None,
                    partial_prefix: false,
                    source_file: None,
                    source_line: None,
                }))
            }
            "response_item" => {
                let payload = val.get("payload").unwrap_or(&Value::Null);
                if payload.get("type").and_then(Value::as_str) == Some("message") {
                    let msg = json!({
                        "role": payload.get("role").and_then(Value::as_str).unwrap_or("user"),
                        "content": payload.get("content").cloned().unwrap_or(Value::Null),
                    });
                    return Ok(Some(NormalizedTurn {
                        turn_index: 0,
                        session_id: extract_session_id(&val),
                        provider: "openai".to_string(),
                        model: extract_model(&val).unwrap_or_else(|| "gpt-5-codex".to_string()),
                        timestamp: extract_timestamp(&val),
                        segments: vec![PrefixSegment::from_value(
                            SegmentKind::Messages,
                            "$.input",
                            Value::Array(vec![msg]),
                        )],
                        cache_breakpoints: Vec::new(),
                        ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                        usage: None,
                        raw_request: None,
                        partial_prefix: false,
                        source_file: None,
                        source_line: None,
                    }));
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn parse_lines(&self, lines: &[&str]) -> (Vec<NormalizedTurn>, Vec<LoadWarning>) {
        let mut turns: Vec<NormalizedTurn> = Vec::new();
        let mut warnings: Vec<LoadWarning> = Vec::new();

        let mut session_id = "codex-session".to_string();
        let mut model = "gpt-5-codex".to_string();
        let mut instructions: Option<Value> = None;
        let mut tools: Option<Value> = None;
        let mut history: Vec<Value> = Vec::new();
        let mut pending_assistant_turn_idx: Option<usize> = None;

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
                        message: format!("malformed Codex JSONL line: {err}"),
                    });
                    continue;
                }
            };

            let ev_type = val.get("type").and_then(Value::as_str).unwrap_or_default();
            let timestamp = extract_timestamp(&val);
            let line_no = idx.saturating_add(1);

            match ev_type {
                "session_meta" => {
                    let payload = val.get("payload").unwrap_or(&val);
                    if let Some(id) = payload.get("id").and_then(Value::as_str) {
                        session_id = id.to_string();
                    }
                    if let Some(m) = payload.get("model").and_then(Value::as_str) {
                        model = m.to_string();
                    }
                    if let Some(inst) = payload
                        .get("instructions")
                        .or_else(|| payload.get("base_instructions"))
                        && !inst.is_null()
                    {
                        instructions = Some(inst.clone());
                    }
                    if let Some(t) = payload.get("tools")
                        && !t.is_null()
                    {
                        tools = Some(t.clone());
                    }
                }
                "thread.started" => {
                    if let Some(id) = val.get("thread_id").and_then(Value::as_str) {
                        session_id = id.to_string();
                    }
                    if let Some(m) = val.get("model").and_then(Value::as_str) {
                        model = m.to_string();
                    }
                }
                "turn_context" => {
                    let payload = val.get("payload").unwrap_or(&val);
                    if let Some(m) = payload.get("model").and_then(Value::as_str) {
                        model = m.to_string();
                    }
                    if let Some(inst) = payload.get("instructions")
                        && !inst.is_null()
                    {
                        instructions = Some(inst.clone());
                    }
                    if let Some(t) = payload.get("tools")
                        && !t.is_null()
                    {
                        tools = Some(t.clone());
                    }
                }
                "response_item" => {
                    let payload = val.get("payload").unwrap_or(&Value::Null);
                    let item_type = payload.get("type").and_then(Value::as_str).unwrap_or("");
                    match item_type {
                        "message" => {
                            let role = payload
                                .get("role")
                                .and_then(Value::as_str)
                                .unwrap_or("user");
                            let content = payload.get("content").cloned().unwrap_or(Value::Null);
                            if role == "developer" || role == "system" {
                                if instructions.is_none() {
                                    instructions = Some(content);
                                } else {
                                    history.push(json!({"role": role, "content": content}));
                                }
                            } else if role == "assistant" {
                                let segs = build_codex_segments(&tools, &instructions, &history);
                                let turn_idx = turns.len();
                                turns.push(NormalizedTurn {
                                    turn_index: turn_idx,
                                    session_id: session_id.clone(),
                                    provider: "openai".to_string(),
                                    model: model.clone(),
                                    timestamp,
                                    segments: segs,
                                    cache_breakpoints: Vec::new(),
                                    ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                                    usage: None,
                                    raw_request: None,
                                    partial_prefix: false,
                                    source_file: None,
                                    source_line: Some(line_no),
                                });
                                pending_assistant_turn_idx = Some(turn_idx);
                                history.push(json!({"role": "assistant", "content": content}));
                            } else {
                                history.push(json!({"role": role, "content": content}));
                            }
                        }
                        "function_call" => {
                            let segs = build_codex_segments(&tools, &instructions, &history);
                            let turn_idx = turns.len();
                            turns.push(NormalizedTurn {
                                turn_index: turn_idx,
                                session_id: session_id.clone(),
                                provider: "openai".to_string(),
                                model: model.clone(),
                                timestamp,
                                segments: segs,
                                cache_breakpoints: Vec::new(),
                                ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                                usage: None,
                                raw_request: None,
                                partial_prefix: false,
                                source_file: None,
                                source_line: Some(line_no),
                            });
                            pending_assistant_turn_idx = Some(turn_idx);
                            history.push(payload.clone());
                        }
                        "function_call_output" => {
                            history.push(payload.clone());
                        }
                        _ => {}
                    }
                }
                "item.completed" => {
                    if let Some(item) = val.get("item") {
                        history.push(item.clone());
                    }
                }
                "event_msg" => {
                    let payload = val.get("payload").unwrap_or(&Value::Null);
                    let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
                    if ptype == "token_count"
                        && let Some(usage) = extract_codex_token_count_usage(payload)
                    {
                        if let Some(t_idx) = pending_assistant_turn_idx.take()
                            && let Some(turn) = turns.get_mut(t_idx)
                        {
                            turn.usage = Some(usage);
                            if turn.timestamp.timestamp() == 0 {
                                turn.timestamp = timestamp;
                            }
                        } else {
                            let segs = build_codex_segments(&tools, &instructions, &history);
                            turns.push(NormalizedTurn {
                                turn_index: turns.len(),
                                session_id: session_id.clone(),
                                provider: "openai".to_string(),
                                model: model.clone(),
                                timestamp,
                                segments: segs,
                                cache_breakpoints: Vec::new(),
                                ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                                usage: Some(usage),
                                raw_request: None,
                                partial_prefix: false,
                                source_file: None,
                                source_line: Some(line_no),
                            });
                        }
                    }
                }
                "turn.completed" => {
                    let usage = val.get("usage").and_then(extract_usage_obj);
                    let segs = build_codex_segments(&tools, &instructions, &history);
                    turns.push(NormalizedTurn {
                        turn_index: turns.len(),
                        session_id: session_id.clone(),
                        provider: "openai".to_string(),
                        model: model.clone(),
                        timestamp,
                        segments: segs,
                        cache_breakpoints: Vec::new(),
                        ttl_seconds: Some(CODEX_DEFAULT_TTL_SECS),
                        usage,
                        raw_request: None,
                        partial_prefix: false,
                        source_file: None,
                        source_line: Some(line_no),
                    });
                    pending_assistant_turn_idx = None;
                }
                _ => {
                    // Older Codex rollout header line without `type`.
                    if val.get("instructions").is_some() && val.get("id").is_some() {
                        if let Some(id) = val.get("id").and_then(Value::as_str) {
                            session_id = id.to_string();
                        }
                        instructions = val.get("instructions").cloned();
                    }
                }
            }
        }

        (turns, warnings)
    }
}

fn build_codex_segments(
    tools: &Option<Value>,
    instructions: &Option<Value>,
    history: &[Value],
) -> Vec<PrefixSegment> {
    let mut segs = Vec::with_capacity(3);
    if let Some(t) = tools {
        segs.push(PrefixSegment::from_value(
            SegmentKind::Tools,
            "$.tools",
            t.clone(),
        ));
    }
    if let Some(inst) = instructions {
        segs.push(PrefixSegment::from_value(
            SegmentKind::System,
            "$.instructions",
            inst.clone(),
        ));
    }
    if !history.is_empty() {
        segs.push(PrefixSegment::from_value(
            SegmentKind::Messages,
            "$.input",
            Value::Array(history.to_vec()),
        ));
    }
    segs
}

fn extract_codex_token_count_usage(payload: &Value) -> Option<CacheUsage> {
    let info = payload.get("info").unwrap_or(payload);
    if let Some(last) = info.get("last_token_usage")
        && let Some(usage) = extract_usage_obj(last)
    {
        return Some(usage);
    }
    if let Some(total) = info.get("total_token_usage")
        && let Some(usage) = extract_usage_obj(total)
    {
        return Some(usage);
    }
    extract_usage_obj(info)
}

fn extract_usage_obj(u: &Value) -> Option<CacheUsage> {
    let input = u
        .get("input_tokens")
        .or_else(|| u.get("prompt_tokens"))
        .and_then(Value::as_u64)?;
    let cached = u
        .get("cached_input_tokens")
        .or_else(|| u.get("cached_tokens"))
        .or_else(|| {
            u.get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
        })
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = u
        .get("output_tokens")
        .or_else(|| u.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Some(CacheUsage {
        total_input_tokens: input,
        cache_read_tokens: cached.min(input),
        cache_write_tokens: 0,
        output_tokens: output,
    })
}

fn extract_session_id(val: &Value) -> String {
    val.get("session_id")
        .or_else(|| val.get("thread_id"))
        .or_else(|| val.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("codex-session")
        .to_string()
}

fn extract_model(val: &Value) -> Option<String> {
    val.get("model")
        .or_else(|| val.get("payload").and_then(|p| p.get("model")))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn extract_timestamp(val: &Value) -> DateTime<Utc> {
    if let Some(ts_str) = val
        .get("timestamp")
        .or_else(|| val.get("payload").and_then(|p| p.get("timestamp")))
        .and_then(Value::as_str)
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
