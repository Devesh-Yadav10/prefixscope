use prefixscope_core::{RuleFinding, SegmentKind, Severity};
use serde_json::Value;

use crate::{
    CacheRule, CompactionKind, TurnDiffContext, detect_destructive_compaction,
    detect_destructive_compaction_hashes, effective_wasted_tokens,
};

/// `PS008`: Destructive history compaction or sliding-window truncation overwrites prefix history.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps008DestructiveCompaction;

impl CacheRule for Ps008DestructiveCompaction {
    fn code(&self) -> &'static str {
        "PS008"
    }

    fn name(&self) -> &'static str {
        "destructive-history-compaction"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn description(&self) -> &'static str {
        "Destructive history compaction or sliding-window eviction overwrote the start of conversation messages"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let prev = ctx.prev_turn?;
        let div = ctx.diff.divergence.as_ref()?;
        if div.segment_kind != SegmentKind::Messages {
            return None;
        }

        let prev_seg = prev.segment(SegmentKind::Messages)?;
        let curr_seg = ctx.curr_turn.segment(SegmentKind::Messages)?;

        let (kind, prev_len, curr_len) = if let (Value::Array(p_arr), Value::Array(c_arr)) =
            (&prev_seg.value, &curr_seg.value)
        {
            (
                detect_destructive_compaction(p_arr, c_arr)?,
                p_arr.len(),
                c_arr.len(),
            )
        } else if prev_seg.value.is_null()
            && curr_seg.value.is_null()
            && (!prev_seg.item_hashes.is_empty() || !curr_seg.item_hashes.is_empty())
        {
            (
                detect_destructive_compaction_hashes(&prev_seg.item_hashes, &curr_seg.item_hashes)?,
                prev_seg.item_hashes.len(),
                curr_seg.item_hashes.len(),
            )
        } else {
            return None;
        };

        let wasted = effective_wasted_tokens(ctx);

        let detail = match kind {
            CompactionKind::TruncatedHistory => format!(
                "Conversation history shrank destructively from {prev_len} to {curr_len} messages"
            ),
            CompactionKind::SlidingWindowEviction => {
                "Sliding-window eviction dropped the earliest messages from the front of `messages`"
                    .to_string()
            }
            CompactionKind::HeadSummaryOverwrite => {
                "Early conversation history was overwritten in place with a compacted summary block"
                    .to_string()
            }
        };

        Some(RuleFinding {
            rule_code: self.code().to_string(),
            rule_name: self.name().to_string(),
            severity: self.severity(),
            json_path: div.json_path.clone(),
            explanation: format!(
                "{detail} at `{}` (token {}), destroying KV-cache reuse for the prior conversation prefix.",
                div.json_path, div.token_offset
            ),
            remediation: "Avoid sliding-window truncation on every turn. Either use append-only summary handoffs into a fresh session only at high context thresholds, or keep the prefix immutable until compaction is genuinely required.".to_string(),
            estimated_wasted_tokens: wasted,
        })
    }
}
