# Add a Cache Rule, Provider, or Trace Adapter in 15 Minutes

`prefixscope` is intentionally built around three narrow Rust traits so new rules, providers, and trace adapters require touching **one new file**, **one registration line**, and **one fixture test**.

---

## Part 1: Add a New `CacheRule` (`PS009+`)

Suppose you want to detect `PS009`: non-deterministic JSON whitespace or floating-point formatting noise inside tool outputs or metadata.

### Step 1: Create `crates/prefixscope-rules/src/ps009_<your_rule>.rs`

Implement the `CacheRule` trait from `crates/prefixscope-rules/src/lib.rs`:

```rust
use prefixscope_core::{RuleFinding, SegmentKind, Severity};

use crate::{CacheRule, TurnDiffContext, effective_wasted_tokens};

#[derive(Debug, Default, Clone, Copy)]
pub struct Ps009ExampleRule;

impl CacheRule for Ps009ExampleRule {
    fn code(&self) -> &'static str {
        "PS009"
    }

    fn name(&self) -> &'static str {
        "example-prefix-pattern"
    }

    fn severity(&self) -> Severity {
        Severity::Warning
    }

    fn description(&self) -> &'static str {
        "Short one-line description of the KV-cache anti-pattern"
    }

    fn check(&self, ctx: &TurnDiffContext<'_>) -> Option<RuleFinding> {
        let _prev = ctx.prev_turn?;
        let div = ctx.diff.divergence.as_ref()?;
        if div.segment_kind != SegmentKind::System {
            return None;
        }

        // Inspect `div.before_snippet`, `div.after_snippet`, `prev`, and `ctx.curr_turn`.
        if !div.after_snippet.contains("example-trigger") {
            return None;
        }

        Some(RuleFinding {
            rule_code: self.code().to_string(),
            rule_name: self.name().to_string(),
            severity: self.severity(),
            json_path: div.json_path.clone(),
            explanation: format!(
                "Prefix diverged at `{}` (token {}), busting downstream KV-cache blocks.",
                div.json_path, div.token_offset
            ),
            remediation: "Explain the exact deterministic code change to eliminate this bust."
                .to_string(),
            estimated_wasted_tokens: effective_wasted_tokens(ctx),
        })
    }
}
```

### Step 2: Export and Register (2 lines)

1. In `crates/prefixscope-rules/src/lib.rs`, add `pub mod ps009_example;` and `pub use ps009_example::Ps009ExampleRule;`.
2. In `crates/prefixscope-rules/src/registry.rs`, register it inside `RuleRegistry::default_registry()`:

```rust
reg.register(Box::new(Ps009ExampleRule));
```

Note: The CLI `--fail-on` validator and Python `gate()` dynamically read `RuleRegistry::default_registry().codes()`, so your new rule code is automatically recognized across CLI, SARIF, HTML, and PyO3!

### Step 3: Add Positive & Negative Tests

Add two tests to `crates/prefixscope-rules/tests/rules_positive_and_negative.rs`:
1. A **positive test** proving `PS009` fires with the expected `json_path` and `estimated_wasted_tokens > 0`.
2. A **negative test** proving `PS009` stays silent on healthy append-only sessions and does not collide with `PS001`..`PS008`.

Run:

```bash
cargo test -p prefixscope-rules
```

---

## Part 2: Add a New `ProviderSpec`

Want to add AWS Bedrock Converse, Azure OpenAI, DeepSeek native, Fireworks, or Ollama?

### Step 1: Create `crates/prefixscope-providers/src/<provider>.rs`

Implement `ProviderSpec` from `crates/prefixscope-providers/src/lib.rs`:

```rust
use http::HeaderMap;
use prefixscope_core::{BlockAlignment, CacheBreakpoint, CacheUsage, PrefixSegment};
use serde_json::Value;

use crate::ProviderSpec;

#[derive(Debug, Default, Clone, Copy)]
pub struct ExampleProvider;

impl ProviderSpec for ExampleProvider {
    fn id(&self) -> &'static str {
        "example"
    }

    fn detect_request(&self, path: &str, headers: &HeaderMap, body: &Value) -> bool {
        path.contains("/converse") || headers.contains_key("x-amzn-bedrock-model")
            || body.get("inferenceConfig").is_some()
    }

    fn extract_prefix_segments(&self, body: &Value) -> Vec<PrefixSegment> {
        // Extract segments in the exact prefix evaluation order used by the provider
        // (e.g. toolConfig -> system -> messages).
        Vec::new()
    }

    fn block_alignment(&self, _model: &str) -> BlockAlignment {
        BlockAlignment {
            min_cacheable_tokens: 1024,
            block_step_tokens: 1,
            max_breakpoints: Some(4),
            uses_explicit_breakpoints: true,
        }
    }

    fn extract_usage(&self, _response_body_or_sse: &[u8]) -> Option<CacheUsage> {
        None
    }

    fn ttl_seconds(&self, _body: &Value) -> Option<u64> {
        Some(300)
    }

    fn cache_breakpoints(&self, _body: &Value, _segments: &[PrefixSegment]) -> Vec<CacheBreakpoint> {
        Vec::new()
    }
}
```

### Step 2: Register and Test

1. Export the module in `crates/prefixscope-providers/src/lib.rs`.
2. Register it in `crates/prefixscope-providers/src/registry.rs` **before** generic `OpenAiProvider` if its wire format overlaps `/v1/chat/completions`.
3. Add pricing rates (if public) to `crates/prefixscope-core/src/pricing.rs`.
4. Add wire-detection, segment-extraction, block-alignment, and usage-parsing tests in `crates/prefixscope-providers/tests/provider_fixtures.rs`.

Run:

```bash
cargo test -p prefixscope-providers
```

---

## Part 3: Add a New `TraceAdapter`

Want `prefixscope audit` and `prefixscope gate` to parse traces directly from LangGraph, PydanticAI, CrewAI, Cursor, or OpenTelemetry GenAI exports?

### Step 1: Create `crates/prefixscope-harnesses/src/<adapter>.rs`

Implement `TraceAdapter` from `crates/prefixscope-harnesses/src/lib.rs`:

```rust
use prefixscope_core::NormalizedTurn;

use crate::{AdapterError, TraceAdapter, trim_line};

#[derive(Debug, Default, Clone, Copy)]
pub struct ExampleAdapter;

impl TraceAdapter for ExampleAdapter {
    fn id(&self) -> &'static str {
        "example-harness"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let trimmed = trim_line(first_line);
        trimmed.starts_with('{') && trimmed.contains("\"example_schema\"")
    }

    fn parse_line(&self, line: &str) -> Result<Option<NormalizedTurn>, AdapterError> {
        let trimmed = trim_line(line);
        if trimmed.is_empty() {
            return Ok(None);
        }
        // Deserialize into NormalizedTurn. If the log format omits system prompts or tools,
        // set `partial_prefix: true` so PS007 skips inferred breakpoints accurately.
        Err(AdapterError::Unsupported("implement me".to_string()))
    }
}
```

If your trace format logs incremental conversation events rather than full request snapshots per line (like Claude Code or Codex CLI), override `parse_lines(&self, lines: &[&str])` to reconstruct cumulative prefixes cleanly.

### Step 2: Register and Add a Sanitized Fixture Test

1. Export in `crates/prefixscope-harnesses/src/lib.rs` and register in `crates/prefixscope-harnesses/src/registry.rs`.
2. Add a small sanitized test trace in `crates/prefixscope-harnesses/tests/adapters_and_loader.rs`.
3. Verify zero warnings and 100% pass:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```
