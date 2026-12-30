pub mod claude_code;
pub mod codex;
pub mod loader;
pub mod opencode;
pub mod raw;
pub mod registry;

use prefixscope_core::NormalizedTurn;
use thiserror::Error;

pub use claude_code::ClaudeCodeAdapter;
pub use codex::CodexAdapter;
pub use loader::{
    AuditBatchResult, AuditFileResult, AuditOptions, LoadWarning, LoadedTraceFile, analyze_turns,
    audit_paths, collect_trace_files, load_turns_from_file,
};
pub use opencode::OpenCodeAdapter;
pub use raw::{RawRecordMeta, RawTraceAdapter, RawTraceRecord, SCHEMA_VERSION};
pub use registry::AdapterRegistry;

/// Strips an optional UTF-8 BOM (`\u{FEFF}`) and surrounding whitespace from a line.
#[inline]
pub(crate) fn trim_line(line: &str) -> &str {
    line.trim_start_matches('\u{FEFF}').trim()
}

/// Strips an optional UTF-8 BOM (`0xEF 0xBB 0xBF`) from the start of a byte slice.
#[inline]
pub(crate) fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

/// Error returned when a trace adapter fails to parse a log record.
#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("malformed JSON line: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing required trace field `{0}`")]
    MissingField(&'static str),
    #[error("unsupported record schema: {0}")]
    Unsupported(String),
}

/// Pluggable offline trace parser (`prefixscope-jsonl`, `claude-code`, `codex`, `opencode`).
pub trait TraceAdapter: Send + Sync {
    /// Stable lowercase adapter identifier.
    fn id(&self) -> &'static str;

    /// Fast sniffer invoked on the first non-empty line of a trace file.
    fn can_parse(&self, first_line: &str) -> bool;

    /// Parses a single JSONL line into an optional `NormalizedTurn` (returning `Ok(None)` for non-turn events).
    fn parse_line(&self, line: &str) -> Result<Option<NormalizedTurn>, AdapterError>;

    /// Parses all lines of a trace file, allowing stateful conversation-log adapters to reconstruct
    /// multi-turn prefix growth and pair user/assistant events.
    fn parse_lines(&self, lines: &[&str]) -> (Vec<NormalizedTurn>, Vec<LoadWarning>) {
        let mut turns = Vec::new();
        let mut warnings = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            match self.parse_line(line) {
                Ok(Some(mut turn)) => {
                    if turn.source_line.is_none() {
                        turn.source_line = Some(idx.saturating_add(1));
                    }
                    turns.push(turn);
                }
                Ok(None) => {}
                Err(err) => warnings.push(LoadWarning {
                    file: std::path::PathBuf::new(),
                    line: idx.saturating_add(1),
                    message: err.to_string(),
                }),
            }
        }
        (turns, warnings)
    }
}
