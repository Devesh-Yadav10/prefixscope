use prefixscope_core::{RuleFinding, SegmentKind, Severity};

use crate::{
    CacheRule, ToolReorderKind, TurnDiffContext, detect_pure_tool_reordering,
    effective_wasted_tokens,
};

/// `PS002`: Non-deterministic JSON key ordering or tool array permutation inside `tools`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps002ToolOrder;

impl CacheRule for Ps002ToolOrder {
    fn code(&self) -> &'static str {
        "PS002"
    }

    fn name(&self) -> &'static str {
        "nondeterministic-tool-ordering"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn description(&self) -> &'static str {
        "Non-deterministic JSON key order or tool array permutation inside tool definitions"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let prev = ctx.prev_turn?;
        let div = ctx.diff.divergence.as_ref()?;
        if div.segment_kind != SegmentKind::Tools {
            return None;
        }

        let prev_tools = prev.segment(SegmentKind::Tools)?;
        let curr_tools = ctx.curr_turn.segment(SegmentKind::Tools)?;
        let kind = detect_pure_tool_reordering(&prev_tools.value, &curr_tools.value)?;
        let wasted = effective_wasted_tokens(ctx);

        let detail = match kind {
            ToolReorderKind::JsonKeyOrder => {
                "JSON object keys inside tool definitions changed serialization order while remaining semantically identical"
            }
            ToolReorderKind::ArrayPermutation => {
                "The exact same set of tools was emitted in a different array order between turns"
            }
        };

        Some(RuleFinding {
            rule_code: self.code().to_string(),
            rule_name: self.name().to_string(),
            severity: self.severity(),
            json_path: div.json_path.clone(),
            explanation: format!(
                "{detail} at `{}` (byte {}, token {}), busting the entire downstream KV-cache.",
                div.json_path, div.byte_offset, div.token_offset
            ),
            remediation: "Sort tool definitions deterministically by tool name and serialize JSON schema keys in sorted canonical order (or enable `prefixscope proxy --stabilize`).".to_string(),
            estimated_wasted_tokens: wasted,
        })
    }
}
