use prefixscope_core::{RuleFinding, Severity};

use crate::{CacheRule, TurnDiffContext, effective_wasted_tokens};

/// `PS006`: Inter-turn idle gap exceeded the provider's prompt cache TTL window.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps006TtlExpiry;

impl CacheRule for Ps006TtlExpiry {
    fn code(&self) -> &'static str {
        "PS006"
    }

    fn name(&self) -> &'static str {
        "cache-ttl-expired"
    }

    fn severity(&self) -> Severity {
        Severity::Warning
    }

    fn description(&self) -> &'static str {
        "Elapsed idle time between turns exceeded the provider cache TTL window"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let prev = ctx.prev_turn?;
        if !ctx.diff.ttl_expired
            || ctx.diff.prev_total_tokens == 0
            || ctx.diff.prev_cacheable_tokens == 0
        {
            return None;
        }
        // Do not fire a TTL expiry false positive when actual provider usage confirms a cache hit.
        if ctx.curr_turn.usage.is_some_and(|u| u.cache_read_tokens > 0) {
            return None;
        }

        let elapsed = ctx.diff.elapsed_since_prev_seconds?;
        let default_ttl = prev.ttl_seconds.or(ctx.curr_turn.ttl_seconds);

        // On mixed-TTL explicit breakpoints (e.g. Anthropic 1h + 5m), report the specific
        // expired cacheable breakpoint TTL rather than the maximum TTL across all breakpoints.
        let expired_bp = if ctx.alignment.uses_explicit_breakpoints {
            let limit = ctx
                .alignment
                .max_breakpoints
                .unwrap_or(prev.cache_breakpoints.len());
            prev.cache_breakpoints
                .iter()
                .take(limit)
                .filter(|bp| bp.token_offset >= ctx.alignment.min_cacheable_tokens)
                .find_map(|bp| {
                    let bp_ttl = bp.ttl_seconds.or(default_ttl)?;
                    (bp_ttl > 0 && elapsed > bp_ttl).then_some((bp.json_path.as_str(), bp_ttl))
                })
        } else {
            None
        };

        let (json_path, ttl) = match expired_bp {
            Some((bp_path, bp_ttl)) => (bp_path.to_string(), bp_ttl),
            None => ("$".to_string(), default_ttl?),
        };
        let wasted = effective_wasted_tokens(ctx);

        Some(RuleFinding {
            rule_code: self.code().to_string(),
            rule_name: self.name().to_string(),
            severity: self.severity(),
            json_path,
            explanation: format!(
                "Idle gap of {elapsed}s between turn {} and turn {} exceeded the {}s cache TTL for provider `{}`.",
                prev.turn_index, ctx.curr_turn.turn_index, ttl, ctx.curr_turn.provider
            ),
            remediation: "Reduce inter-turn idle delays (for example long-running blocking tool calls), or upgrade to an extended cache TTL tier (such as Anthropic `ttl: \"1h\"` or OpenAI `prompt_cache_retention: \"24h\"`) for long-lived sessions.".to_string(),
            estimated_wasted_tokens: wasted,
        })
    }
}
