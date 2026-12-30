use prefixscope_core::{RuleFinding, SegmentKind, Severity};

use crate::{CacheRule, TurnDiffContext, detect_pure_tool_reordering, effective_wasted_tokens};

/// `PS003`: Adding, removing, or modifying tool definitions mid-session shifts the prefix.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps003MidSessionToolShift;

impl CacheRule for Ps003MidSessionToolShift {
    fn code(&self) -> &'static str {
        "PS003"
    }

    fn name(&self) -> &'static str {
        "mid-session-tool-mutation"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn description(&self) -> &'static str {
        "Tools were added, removed, or modified mid-session, shifting the downstream KV-cache prefix"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let prev = ctx.prev_turn?;
        let div = ctx.diff.divergence.as_ref()?;
        if div.segment_kind != SegmentKind::Tools {
            return None;
        }

        let prev_tools = prev.segment(SegmentKind::Tools);
        let curr_tools = ctx.curr_turn.segment(SegmentKind::Tools);

        // Exclude pure key/array reordering (handled exclusively by PS002).
        if let (Some(p), Some(c)) = (prev_tools, curr_tools)
            && detect_pure_tool_reordering(&p.value, &c.value).is_some()
        {
            return None;
        }

        let prev_count = prev_tools
            .and_then(|s| s.value.as_array())
            .map_or(0, Vec::len);
        let curr_count = curr_tools
            .and_then(|s| s.value.as_array())
            .map_or(0, Vec::len);

        let action = if curr_count > prev_count {
            format!("Tool list grew from {prev_count} to {curr_count} entries")
        } else if curr_count < prev_count {
            format!("Tool list shrank from {prev_count} to {curr_count} entries")
        } else {
            "Tool schema or description changed mid-session".to_string()
        };

        let wasted = effective_wasted_tokens(ctx);

        Some(RuleFinding {
            rule_code: self.code().to_string(),
            rule_name: self.name().to_string(),
            severity: self.severity(),
            json_path: div.json_path.clone(),
            explanation: format!(
                "{action} at `{}` (token {}), invalidating cached system prompt and conversation history.",
                div.json_path, div.token_offset
            ),
            remediation: "Keep the registered tool catalog fixed for the lifetime of a session. Gate tool availability via instructions or a single stable router tool instead of mutating `tools[]` mid-turn.".to_string(),
            estimated_wasted_tokens: wasted,
        })
    }
}
