use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use prefixscope_core::{
    BlockAlignment, NormalizedTurn, PrefixDiffEngine, PricingTable, SessionReport, TurnReport,
};
use prefixscope_providers::ProviderRegistry;
use prefixscope_rules::{RuleRegistry, TurnDiffContext};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{AdapterRegistry, OpenCodeAdapter, RawTraceAdapter, strip_utf8_bom, trim_line};

const MAX_WALK_DEPTH: usize = 64;
const MAX_DETECT_LINES: usize = 16;
const MAX_DETECT_BYTES: usize = 8 * 1024 * 1024;

static PROVIDERS: OnceLock<ProviderRegistry> = OnceLock::new();
static RULES: OnceLock<RuleRegistry> = OnceLock::new();
static PRICING: OnceLock<PricingTable> = OnceLock::new();

fn cached_providers() -> &'static ProviderRegistry {
    PROVIDERS.get_or_init(ProviderRegistry::default_registry)
}

fn cached_rules() -> &'static RuleRegistry {
    RULES.get_or_init(RuleRegistry::default_registry)
}

fn cached_pricing() -> &'static PricingTable {
    PRICING.get_or_init(PricingTable::builtin)
}

/// Options controlling offline trace loading and KV-cache analysis.
#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    /// Optional provider override (`"anthropic"`, `"openai"`, `"gemini"`, `"vllm"`).
    /// When `None` or `"auto"`, each turn's recorded provider is used.
    pub provider_override: Option<String>,
    /// Optional KV-cache block size in tokens for local vLLM/SGLang alignment (default: 16).
    pub kv_block_size: Option<u64>,
}

/// Non-fatal parse or IO warning emitted while reading a trace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadWarning {
    pub file: PathBuf,
    pub line: usize,
    pub message: String,
}

/// Audit outcome metadata for a single trace file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFileResult {
    pub path: PathBuf,
    pub adapter_id: Option<String>,
    pub session_count: usize,
    pub turn_count: usize,
    pub warning_count: usize,
    pub lines_processed: usize,
}

/// Aggregated audit outcome across one or more trace files / directories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditBatchResult {
    pub files: Vec<AuditFileResult>,
    pub sessions: Vec<SessionReport>,
    pub warnings: Vec<LoadWarning>,
    pub total_files: usize,
    pub total_lines: usize,
    pub elapsed_ms: f64,
}

impl AuditBatchResult {
    /// Returns a single consolidated `SessionReport` for renderers or CI gates:
    /// - If exactly one session was audited, returns that session directly.
    /// - If multiple sessions were audited, aggregates all turns and metrics cleanly
    ///   (excluding each session's cold-start turn 0 from repeat-turn hit rates).
    #[must_use]
    pub fn combined_report(&self) -> Option<SessionReport> {
        if self.sessions.is_empty() {
            return None;
        }
        if self.sessions.len() == 1 {
            return Some(self.sessions[0].clone());
        }

        let mut all_turns: Vec<TurnReport> = Vec::new();
        let mut total_input_tokens: u64 = 0;
        let mut total_survived_cached_tokens: u64 = 0;
        let mut total_busted_tokens: u64 = 0;
        let mut repeat_input: u64 = 0;
        let mut repeat_survived: u64 = 0;
        let mut actual_input: u64 = 0;
        let mut actual_cached: u64 = 0;
        let mut has_actual = false;
        let mut total_estimated_input_usd = 0.0_f64;
        let mut total_wasted_usd = 0.0_f64;
        let mut total_saved_usd = 0.0_f64;
        let mut findings_by_code: BTreeMap<String, usize> = BTreeMap::new();

        for sess in &self.sessions {
            total_input_tokens = total_input_tokens.saturating_add(sess.total_input_tokens);
            total_survived_cached_tokens =
                total_survived_cached_tokens.saturating_add(sess.total_survived_cached_tokens);
            total_busted_tokens = total_busted_tokens.saturating_add(sess.total_busted_tokens);
            total_estimated_input_usd += sess.total_estimated_input_usd;
            total_wasted_usd += sess.total_wasted_usd;
            total_saved_usd += sess.total_saved_usd;

            // Compute repeat-turn expected and actual hit rates strictly by position (`pos > 0`)
            // rather than `turn_index > 0`, matching `summarize_session`.
            for (pos, turn) in sess.turns.iter().enumerate() {
                if pos > 0 {
                    repeat_input = repeat_input.saturating_add(turn.curr_total_tokens);
                    repeat_survived = repeat_survived.saturating_add(turn.survived_cached_tokens);
                    if let Some(u) = turn.usage {
                        has_actual = true;
                        actual_input = actual_input.saturating_add(u.total_input_tokens);
                        actual_cached = actual_cached.saturating_add(u.cache_read_tokens);
                    }
                }
                all_turns.push(turn.clone());
            }

            for (code, count) in &sess.findings_by_code {
                let entry = findings_by_code.entry(code.clone()).or_insert(0);
                *entry = entry.saturating_add(*count);
            }
        }

        let overall_expected_hit_rate = if repeat_input == 0 {
            0.0
        } else {
            (repeat_survived as f64 / repeat_input as f64).clamp(0.0, 1.0)
        };
        let overall_actual_hit_rate = if has_actual && actual_input > 0 {
            Some((actual_cached as f64 / actual_input as f64).clamp(0.0, 1.0))
        } else {
            None
        };

        let first = &self.sessions[0];
        let provider = if self.sessions.iter().all(|s| s.provider == first.provider) {
            first.provider.clone()
        } else {
            "mixed".to_string()
        };
        let model = if self.sessions.iter().all(|s| s.model == first.model) {
            first.model.clone()
        } else {
            "mixed".to_string()
        };

        Some(SessionReport {
            session_id: format!("combined-{}sessions", self.sessions.len()),
            provider,
            model,
            total_turns: all_turns.len(),
            total_input_tokens,
            total_survived_cached_tokens,
            total_busted_tokens,
            overall_expected_hit_rate,
            overall_actual_hit_rate,
            total_estimated_input_usd,
            total_wasted_usd,
            total_saved_usd,
            turns: all_turns,
            findings_by_code,
        })
    }
}

/// Recursively expands files and directories into a sorted list of candidate trace files,
/// ignoring directory symlinks and enforcing a bounded recursion depth to prevent symlink loops.
pub fn collect_trace_files(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        let meta = fs::metadata(path)?;
        if meta.is_file() {
            files.push(path.clone());
        } else if meta.is_dir() {
            walk_dir_recursive(path, 0, &mut files)?;
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn walk_dir_recursive(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if depth >= MAX_WALK_DEPTH {
        return Ok(());
    }

    let mut entries: Vec<(PathBuf, fs::FileType)> = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never follow symlinks during recursive directory traversal (prevents infinite cycles).
        if ft.is_symlink() {
            continue;
        }
        entries.push((entry.path(), ft));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (path, ft) in entries {
        if ft.is_dir() {
            walk_dir_recursive(&path, depth.saturating_add(1), out)?;
        } else if ft.is_file() && is_supported_trace_extension(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_supported_trace_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "jsonl" | "ndjson" | "json"
            )
        })
}

/// Extracts up to `max_lines` complete lines from `raw_bytes` (capped at `max_bytes`),
/// ensuring single JSONL lines > 64 KiB are never truncated mid-object during format sniffing.
fn extract_detection_lines(raw_bytes: &[u8], max_lines: usize, max_bytes: usize) -> Vec<String> {
    let bytes = strip_utf8_bom(raw_bytes);
    let limit = bytes.len().min(max_bytes);
    let mut lines = Vec::with_capacity(max_lines.min(16));
    let mut start = 0usize;

    while start < limit && lines.len() < max_lines {
        let rest = &bytes[start..limit];
        let end = match rest.iter().position(|&b| b == b'\n') {
            Some(rel) => start + rel,
            None => {
                // If line extends beyond `limit` within raw_bytes, advance to actual newline up to raw_bytes.len()
                // only if still under max_bytes; otherwise take up to `limit`.
                limit
            }
        };
        let line_slice = &bytes[start..end];
        let line_clean = line_slice.strip_suffix(b"\r").unwrap_or(line_slice);
        lines.push(String::from_utf8_lossy(line_clean).into_owned());
        start = if end < limit { end + 1 } else { limit };
    }
    lines
}

fn normalize_source_file_label(path: &Path) -> String {
    if !path.is_absolute() {
        return path
            .to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Ok(rel) = path.strip_prefix(&cwd)
    {
        return rel.to_string_lossy().replace('\\', "/");
    }
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "trace.jsonl".to_string())
}

/// Parsed turns and warnings loaded from a single trace file.
#[derive(Debug, Clone)]
pub struct LoadedTraceFile {
    pub adapter_id: Option<String>,
    pub turns: Vec<NormalizedTurn>,
    pub warnings: Vec<LoadWarning>,
    pub lines_processed: usize,
}

/// Loads normalized turns and non-fatal warnings from a single trace file.
pub fn load_turns_from_file(
    path: &Path,
    registry: &AdapterRegistry,
) -> io::Result<LoadedTraceFile> {
    let raw_bytes_owned = fs::read(path)?;
    let raw_bytes = strip_utf8_bom(&raw_bytes_owned);
    let source_label = normalize_source_file_label(path);

    // Extract complete lines up to 16 lines (capped at 8 MiB) so lines > 64 KiB sniff cleanly.
    let probe_lines = extract_detection_lines(raw_bytes, MAX_DETECT_LINES, MAX_DETECT_BYTES);

    // Check single-document OpenCode JSON export (pretty-printed or compact JSON object).
    if raw_bytes.len() <= 32 * 1024 * 1024 {
        let head_len = raw_bytes.len().min(64 * 1024);
        let head_text = String::from_utf8_lossy(&raw_bytes[..head_len]);
        let trimmed_start = trim_line(&head_text);
        if trimmed_start.starts_with('{') && trimmed_start.contains("\"messages\"") {
            let full_text = String::from_utf8_lossy(raw_bytes);
            if OpenCodeAdapter::is_export_document(&full_text) {
                let adapter = OpenCodeAdapter;
                return match adapter.parse_export_document(&full_text) {
                    Ok(mut turns) => {
                        for t in &mut turns {
                            t.source_file = Some(source_label.clone());
                        }
                        Ok(LoadedTraceFile {
                            adapter_id: Some("opencode".to_string()),
                            turns,
                            warnings: Vec::new(),
                            lines_processed: 1,
                        })
                    }
                    Err(err) => Ok(LoadedTraceFile {
                        adapter_id: Some("opencode".to_string()),
                        turns: Vec::new(),
                        warnings: vec![LoadWarning {
                            file: path.to_path_buf(),
                            line: 1,
                            message: err.to_string(),
                        }],
                        lines_processed: 1,
                    }),
                };
            }
        }
    }

    let mut detected = None;
    let mut leading_warnings = Vec::new();
    for (idx, line) in probe_lines.iter().enumerate() {
        let trimmed = trim_line(line);
        if trimmed.is_empty() {
            continue;
        }
        if let Some(adapter) = registry.detect(trimmed) {
            detected = Some(adapter);
            break;
        }
        if serde_json::from_str::<serde_json::Value>(trimmed).is_err() {
            leading_warnings.push(LoadWarning {
                file: path.to_path_buf(),
                line: idx.saturating_add(1),
                message: "malformed JSON line before format detection".to_string(),
            });
        }
    }

    // Fast parallel byte-chunk path for large native `prefixscope-trace-v1` JSONL files.
    if let Some(adapter) = detected
        && adapter.id() == "prefixscope-jsonl"
        && raw_bytes.len() >= 64 * 1024
    {
        let (mut turns, mut warnings, lines_processed) =
            RawTraceAdapter::parse_bytes_parallel(raw_bytes);
        for t in &mut turns {
            t.source_file = Some(source_label.clone());
        }
        for w in &mut warnings {
            if w.file.as_os_str().is_empty() {
                w.file = path.to_path_buf();
            }
        }
        return Ok(LoadedTraceFile {
            adapter_id: Some("prefixscope-jsonl".to_string()),
            turns,
            warnings,
            lines_processed,
        });
    }

    let content = String::from_utf8_lossy(raw_bytes);
    let lines: Vec<&str> = content.lines().collect();
    let line_count = lines.len();

    let Some(adapter) = detected else {
        if line_count > 0 && leading_warnings.is_empty() {
            leading_warnings.push(LoadWarning {
                file: path.to_path_buf(),
                line: 1,
                message: "unrecognized trace format (no registered adapter matched)".to_string(),
            });
        }
        return Ok(LoadedTraceFile {
            adapter_id: None,
            turns: Vec::new(),
            warnings: leading_warnings,
            lines_processed: line_count,
        });
    };

    let (mut turns, mut warnings) = adapter.parse_lines(&lines);
    for t in &mut turns {
        t.source_file = Some(source_label.clone());
    }
    for w in &mut warnings {
        if w.file.as_os_str().is_empty() {
            w.file = path.to_path_buf();
        }
    }
    Ok(LoadedTraceFile {
        adapter_id: Some(adapter.id().to_string()),
        turns,
        warnings,
        lines_processed: line_count,
    })
}

/// Runs KV-cache prefix diffing and `PS001`..`PS008` rules in parallel over loaded turns,
/// grouped by `session_id`.
#[must_use]
pub fn analyze_turns(
    turns: Vec<NormalizedTurn>,
    provider_override: Option<&str>,
) -> Vec<SessionReport> {
    analyze_turns_with_options(
        turns,
        &AuditOptions {
            provider_override: provider_override.map(str::to_string),
            kv_block_size: None,
        },
    )
}

/// Runs KV-cache prefix diffing and built-in rules with full [`AuditOptions`].
#[must_use]
pub fn analyze_turns_with_options(
    turns: Vec<NormalizedTurn>,
    options: &AuditOptions,
) -> Vec<SessionReport> {
    analyze_turns_with_rules(turns, options, cached_rules())
}

/// Runs KV-cache prefix diffing and a custom [`RuleRegistry`] with full [`AuditOptions`].
#[must_use]
pub fn analyze_turns_with_rules(
    turns: Vec<NormalizedTurn>,
    options: &AuditOptions,
    rules: &RuleRegistry,
) -> Vec<SessionReport> {
    if turns.is_empty() {
        return Vec::new();
    }

    let normalized_override = options
        .provider_override
        .as_deref()
        .filter(|ov| !ov.eq_ignore_ascii_case("auto") && !ov.is_empty())
        .map(str::to_ascii_lowercase);

    // Group by session_id preserving insertion order with a zero-hash fast path for contiguous turns.
    let mut groups: Vec<Vec<NormalizedTurn>> = Vec::new();
    let mut index_by_sid: HashMap<String, usize> = HashMap::new();

    for turn in turns {
        if let Some(last_group) = groups.last_mut()
            && last_group[0].session_id == turn.session_id
        {
            last_group.push(turn);
            continue;
        }
        if let Some(&group_idx) = index_by_sid.get(&turn.session_id) {
            groups[group_idx].push(turn);
        } else {
            let group_idx = groups.len();
            index_by_sid.insert(turn.session_id.clone(), group_idx);
            groups.push(vec![turn]);
        }
    }

    analyze_session_groups(
        groups,
        normalized_override.as_deref(),
        options.kv_block_size,
        rules,
    )
}

fn analyze_session_groups(
    groups: Vec<Vec<NormalizedTurn>>,
    normalized_override: Option<&str>,
    kv_block_size: Option<u64>,
    rules: &RuleRegistry,
) -> Vec<SessionReport> {
    if groups.is_empty() {
        return Vec::new();
    }

    // Reconcile any non-contiguous or cross-file duplicate session_ids cleanly while keeping
    // O(N) fast path when session groups are already distinct.
    let mut unique_groups: Vec<Vec<NormalizedTurn>> = Vec::with_capacity(groups.len());
    let mut seen: HashMap<String, usize> = HashMap::with_capacity(groups.len());
    for mut group in groups {
        if group.is_empty() {
            continue;
        }
        if let Some(&idx) = seen.get(&group[0].session_id) {
            unique_groups[idx].append(&mut group);
        } else {
            let idx = unique_groups.len();
            seen.insert(group[0].session_id.clone(), idx);
            unique_groups.push(group);
        }
    }

    let custom_providers = kv_block_size.map(ProviderRegistry::with_kv_block_size);
    let providers: &ProviderRegistry = custom_providers
        .as_ref()
        .unwrap_or_else(|| cached_providers());
    let pricing_table = cached_pricing();

    let evaluate_session = |mut session_turns: Vec<NormalizedTurn>| -> SessionReport {
        if let Some(ov) = normalized_override {
            for t in &mut session_turns {
                t.provider = ov.to_string();
            }
        }
        if !session_turns
            .windows(2)
            .all(|w| (w[0].turn_index, w[0].timestamp) <= (w[1].turn_index, w[1].timestamp))
        {
            session_turns.sort_by_key(|t| (t.turn_index, t.timestamp));
        }
        let session_id = session_turns[0].session_id.clone();
        let provider_id = session_turns[0].provider.clone();
        let model = session_turns[0].model.clone();

        let alignment = providers
            .get(&provider_id)
            .map(|p| p.block_alignment(&model))
            .unwrap_or(BlockAlignment {
                min_cacheable_tokens: 1024,
                block_step_tokens: 128,
                max_breakpoints: None,
                uses_explicit_breakpoints: false,
            });
        let pricing = pricing_table.lookup(&provider_id, &model);

        let evaluate_idx = |i: usize| -> TurnReport {
            let prev = if i == 0 {
                None
            } else {
                Some(&session_turns[i - 1])
            };
            let curr = &session_turns[i];
            let mut report = PrefixDiffEngine::compare_turns(prev, curr, &alignment, &pricing);
            let ctx = TurnDiffContext {
                prev_turn: prev,
                curr_turn: curr,
                diff: &report,
                alignment: &alignment,
            };
            report.findings = rules.evaluate(&ctx);
            report
        };

        let turn_reports: Vec<TurnReport> = if session_turns.len() >= 32 {
            (0..session_turns.len())
                .into_par_iter()
                .map(evaluate_idx)
                .collect()
        } else {
            (0..session_turns.len()).map(evaluate_idx).collect()
        };

        PrefixDiffEngine::summarize_session(session_id, provider_id, model, turn_reports)
    };

    if unique_groups.len() >= 4 {
        unique_groups
            .into_par_iter()
            .map(evaluate_session)
            .collect()
    } else {
        unique_groups.into_iter().map(evaluate_session).collect()
    }
}

struct LoadedFileGroups {
    meta: AuditFileResult,
    groups: Vec<Vec<NormalizedTurn>>,
    warnings: Vec<LoadWarning>,
}

/// Audits one or more trace files and/or directories in parallel using `rayon`,
/// merging turns that share a `session_id` across files before running session analysis.
pub fn audit_paths(paths: &[PathBuf], options: &AuditOptions) -> io::Result<AuditBatchResult> {
    let start = Instant::now();
    let files = collect_trace_files(paths)?;
    let registry = AdapterRegistry::default_registry();

    let normalized_override = options
        .provider_override
        .as_deref()
        .filter(|ov| !ov.eq_ignore_ascii_case("auto") && !ov.is_empty())
        .map(str::to_ascii_lowercase);

    // Load files in parallel (keeping the fused grouped fast path for large raw JSONL files).
    let per_file: Vec<io::Result<LoadedFileGroups>> = if files.len() > 1 {
        files
            .par_iter()
            .map(|path| load_file_as_groups(path, &registry))
            .collect()
    } else {
        files
            .iter()
            .map(|path| load_file_as_groups(path, &registry))
            .collect()
    };

    let mut file_results = Vec::with_capacity(per_file.len());
    let mut all_groups: Vec<Vec<NormalizedTurn>> = Vec::new();
    let mut all_warnings = Vec::new();
    let mut total_lines = 0usize;

    for res in per_file {
        let mut item = res?;
        total_lines = total_lines.saturating_add(item.meta.lines_processed);
        if all_groups.is_empty() {
            all_groups = item.groups;
        } else {
            all_groups.append(&mut item.groups);
        }
        if all_warnings.is_empty() {
            all_warnings = item.warnings;
        } else {
            all_warnings.append(&mut item.warnings);
        }
        file_results.push(item.meta);
    }

    let sessions = analyze_session_groups(
        all_groups,
        normalized_override.as_deref(),
        options.kv_block_size,
        cached_rules(),
    );

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(AuditBatchResult {
        total_files: file_results.len(),
        files: file_results,
        sessions,
        warnings: all_warnings,
        total_lines,
        elapsed_ms,
    })
}

fn load_file_as_groups(path: &Path, registry: &AdapterRegistry) -> io::Result<LoadedFileGroups> {
    let source_label = normalize_source_file_label(path);
    let meta_fs = fs::metadata(path)?;
    if meta_fs.len() >= 64 * 1024 {
        let raw_bytes_owned = fs::read(path)?;
        let raw_bytes = strip_utf8_bom(&raw_bytes_owned);
        let probe_lines = extract_detection_lines(raw_bytes, MAX_DETECT_LINES, MAX_DETECT_BYTES);
        let is_raw = probe_lines
            .iter()
            .map(|l| trim_line(l))
            .find(|l| !l.is_empty())
            .and_then(|first| registry.detect(first))
            .is_some_and(|a| a.id() == "prefixscope-jsonl");
        if is_raw {
            let (mut groups, mut warnings, lines_processed) =
                RawTraceAdapter::parse_bytes_parallel_grouped(raw_bytes);
            drop(raw_bytes_owned);
            let mut turn_count = 0usize;
            let mut distinct_sessions: HashSet<&str> = HashSet::new();
            for g in &mut groups {
                turn_count = turn_count.saturating_add(g.len());
                for t in g.iter_mut() {
                    t.source_file = Some(source_label.clone());
                }
                if let Some(first) = g.first() {
                    distinct_sessions.insert(first.session_id.as_str());
                }
            }
            for w in &mut warnings {
                if w.file.as_os_str().is_empty() {
                    w.file = path.to_path_buf();
                }
            }
            let session_count = distinct_sessions.len();
            let meta = AuditFileResult {
                path: path.to_path_buf(),
                adapter_id: Some("prefixscope-jsonl".to_string()),
                session_count,
                turn_count,
                warning_count: warnings.len(),
                lines_processed,
            };
            return Ok(LoadedFileGroups {
                meta,
                groups,
                warnings,
            });
        }
    }

    let loaded = load_turns_from_file(path, registry)?;
    let turn_count = loaded.turns.len();
    let mut groups: Vec<Vec<NormalizedTurn>> = Vec::new();
    let mut index_by_sid: HashMap<String, usize> = HashMap::new();
    for turn in loaded.turns {
        if let Some(last) = groups.last_mut()
            && last[0].session_id == turn.session_id
        {
            last.push(turn);
            continue;
        }
        if let Some(&idx) = index_by_sid.get(&turn.session_id) {
            groups[idx].push(turn);
        } else {
            let idx = groups.len();
            index_by_sid.insert(turn.session_id.clone(), idx);
            groups.push(vec![turn]);
        }
    }

    let meta = AuditFileResult {
        path: path.to_path_buf(),
        adapter_id: loaded.adapter_id,
        session_count: groups.len(),
        turn_count,
        warning_count: loaded.warnings.len(),
        lines_processed: loaded.lines_processed,
    };
    Ok(LoadedFileGroups {
        meta,
        groups,
        warnings: loaded.warnings,
    })
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn regression_m3_walk_dir_depth_guard_stops_at_max_depth() {
        let mut out = Vec::new();
        let cwd = std::env::current_dir().expect("cwd");
        walk_dir_recursive(&cwd, MAX_WALK_DEPTH, &mut out).expect("depth cap ok");
        assert!(out.is_empty());
    }

    #[test]
    fn regression_m4_loader_sorts_equal_turn_index_by_timestamp() {
        let ts_later = chrono::Utc
            .timestamp_opt(1_767_200_100, 0)
            .single()
            .unwrap();
        let ts_earlier = chrono::Utc
            .timestamp_opt(1_767_200_010, 0)
            .single()
            .unwrap();
        let make = |ts| NormalizedTurn {
            turn_index: 0,
            session_id: "sort-ts".to_string(),
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            timestamp: ts,
            segments: Vec::new(),
            cache_breakpoints: Vec::new(),
            ttl_seconds: Some(300),
            usage: None,
            raw_request: None,
            partial_prefix: false,
            source_file: None,
            source_line: None,
        };
        let sessions = analyze_turns(vec![make(ts_later), make(ts_earlier)], None);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].turns[0].timestamp, ts_earlier);
        assert_eq!(sessions[0].turns[1].timestamp, ts_later);
    }
}
