use prefixscope_core::{RuleFinding, SegmentKind, Severity};
use serde_json::Value;

use crate::{
    CacheRule, TurnDiffContext, detect_destructive_compaction,
    detect_destructive_compaction_hashes, effective_wasted_tokens, is_volatile_only_change,
};

/// `PS005`: In-place mutation of an earlier historical message (e.g. `tool_result` status update).
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps005HistoryMutation;

impl CacheRule for Ps005HistoryMutation {
    fn code(&self) -> &'static str {
        "PS005"
    }

    fn name(&self) -> &'static str {
        "historical-message-mutation"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn description(&self) -> &'static str {
        "An earlier message in conversation history was mutated in place instead of appending a new turn"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let prev = ctx.prev_turn?;
        let div = ctx.diff.divergence.as_ref()?;
        if div.segment_kind != SegmentKind::Messages {
            return None;
        }

        let prev_seg = prev.segment(SegmentKind::Messages)?;
        let curr_seg = ctx.curr_turn.segment(SegmentKind::Messages)?;

        if let (Value::Array(p_arr), Value::Array(c_arr)) = (&prev_seg.value, &curr_seg.value) {
            if detect_destructive_compaction(p_arr, c_arr).is_some() {
                // Destructive truncation / compaction is handled by PS008.
                return None;
            }
            if is_volatile_only_change(&div.before_snippet, &div.after_snippet) {
                // Pure volatile timestamp/UUID flip is handled by PS001.
                return None;
            }
        } else if prev_seg.value.is_null()
            && curr_seg.value.is_null()
            && (!prev_seg.item_hashes.is_empty() || !curr_seg.item_hashes.is_empty())
        {
            if detect_destructive_compaction_hashes(&prev_seg.item_hashes, &curr_seg.item_hashes)
                .is_some()
            {
                return None;
            }
        } else if is_volatile_only_change(&prev_seg.canonical_bytes, &curr_seg.canonical_bytes) {
            return None;
        }

        let wasted = effective_wasted_tokens(ctx);

        Some(RuleFinding {
            rule_code: self.code().to_string(),
            rule_name: self.name().to_string(),
            severity: self.severity(),
            json_path: div.json_path.clone(),
            explanation: format!(
                "Historical message content mutated in place at `{}` (token {}; before: `{}`, after: `{}`), busting KV-cache for all subsequent turns.",
                div.json_path, div.token_offset, div.before_snippet, div.after_snippet
            ),
            remediation: "Treat prior messages and `tool_result` entries as strictly append-only immutable records. Emit status updates or refreshed outputs as new messages appended to the end of `messages`.".to_string(),
            estimated_wasted_tokens: wasted,
        })
    }
}
