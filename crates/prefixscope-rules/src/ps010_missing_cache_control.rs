use crate::{CacheRule, TurnDiffContext};
use prefixscope_core::{RuleFinding, Severity};

/// `PS010`: Stable Anthropic prefix reaches the model minimum without explicit cache breakpoints.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps010MissingCacheControl;

impl CacheRule for Ps010MissingCacheControl {
    fn code(&self) -> &'static str {
        "PS010"
    }
    fn name(&self) -> &'static str {
        "missing-anthropic-cache-control"
    }
    fn severity(&self) -> Severity {
        Severity::Warning
    }
    fn description(&self) -> &'static str {
        "Stable Anthropic prefix reaches the model minimum without explicit cache breakpoints"
    }
    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let prev = ctx.prev_turn?;
        let curr = ctx.curr_turn;
        if prev.session_id != curr.session_id
            || prev.provider != "anthropic"
            || curr.provider != "anthropic"
            || prev.model != curr.model
            || prev.partial_prefix
            || curr.partial_prefix
            || !prev.cache_breakpoints.is_empty()
            || !curr.cache_breakpoints.is_empty()
        {
            return None;
        }
        let stable = ctx.diff.matched_prefix_tokens;
        let minimum = ctx.alignment.min_cacheable_tokens;
        if stable < minimum || minimum == 0 {
            return None;
        }
        Some(RuleFinding {
            rule_code: self.code().into(), rule_name: self.name().into(), severity: self.severity(),
            json_path: "$.cache_control".into(),
            explanation: format!("Approximately {stable} stable tokens meet the {minimum}-token minimum, but neither request declares a cache breakpoint."),
            remediation: "Place an explicit cache_control marker at the end of the stable prefix, after reaching the model minimum.".into(),
            estimated_wasted_tokens: stable,
        })
    }
}
