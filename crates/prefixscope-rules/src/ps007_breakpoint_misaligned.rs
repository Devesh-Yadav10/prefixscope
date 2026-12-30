use prefixscope_core::{CacheBreakpoint, RuleFinding, Severity};

use crate::{CacheRule, TurnDiffContext};

/// `PS007`: Explicit `cache_control` breakpoint placed below minimum model token threshold
/// or exceeding the provider's maximum allowed breakpoint count.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps007BreakpointMisaligned;

impl CacheRule for Ps007BreakpointMisaligned {
    fn code(&self) -> &'static str {
        "PS007"
    }

    fn name(&self) -> &'static str {
        "cache-breakpoint-misaligned"
    }

    fn severity(&self) -> Severity {
        Severity::Warning
    }

    fn description(&self) -> &'static str {
        "Explicit cache_control breakpoint is below model minimum token threshold or exceeds maximum breakpoint count"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        // Skip inferred breakpoints reconstructed from passive transcript logs (missing hidden system/tools).
        let bps: Vec<&CacheBreakpoint> = ctx
            .curr_turn
            .cache_breakpoints
            .iter()
            .filter(|bp| !bp.inferred)
            .collect();
        if bps.is_empty() {
            return None;
        }

        // Check 1: Exceeds maximum allowed breakpoints (e.g. > 4 on Anthropic).
        if let Some(max_bp) = ctx.alignment.max_breakpoints
            && bps.len() > max_bp
        {
            let overflow_bp = bps[max_bp];
            let last_covered = bps
                .get(max_bp.saturating_sub(1))
                .map_or(0, |b| b.token_offset);
            let last_requested = bps.last().map_or(0, |b| b.token_offset);
            let uncached_tail = last_requested.saturating_sub(last_covered);

            return Some(RuleFinding {
                rule_code: self.code().to_string(),
                rule_name: self.name().to_string(),
                severity: self.severity(),
                json_path: overflow_bp.json_path.clone(),
                explanation: format!(
                    "Request specifies {} `cache_control` breakpoints, exceeding the `{}` limit of {max_bp}; breakpoint at `{}` (token {}) and beyond will be ignored or rejected.",
                    bps.len(),
                    ctx.curr_turn.provider,
                    overflow_bp.json_path,
                    overflow_bp.token_offset
                ),
                remediation: format!(
                    "Consolidate `cache_control` markers to at most {max_bp} strategic breakpoints (typically end of tools, end of system prompt, and latest stable conversation boundary)."
                ),
                estimated_wasted_tokens: uncached_tail,
            });
        }

        // Check 2: Breakpoint placed below model minimum cacheable token threshold (1024/2048/4096).
        let min_tokens = ctx.alignment.min_cacheable_tokens;
        if let Some(too_small) = bps.iter().find(|bp| bp.token_offset < min_tokens) {
            return Some(RuleFinding {
                rule_code: self.code().to_string(),
                rule_name: self.name().to_string(),
                severity: self.severity(),
                json_path: too_small.json_path.clone(),
                explanation: format!(
                    "Cache breakpoint at `{}` covers only ~{} tokens, which is below the minimum {min_tokens}-token threshold required by `{}` to activate prompt caching.",
                    too_small.json_path, too_small.token_offset, ctx.curr_turn.model
                ),
                remediation: format!(
                    "Move the `cache_control` breakpoint downstream until the cumulative prefix reaches at least {min_tokens} tokens (e.g. combine tools + system prompt before setting the first breakpoint)."
                ),
                estimated_wasted_tokens: too_small.token_offset,
            });
        }

        None
    }
}
