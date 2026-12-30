# Contributing to `prefixscope`

Thank you for your interest in contributing to `prefixscope`! This workspace is structured so external contributors can ship a clean, tested pull request — a new `CacheRule`, `ProviderSpec`, or `TraceAdapter` — in **15 to 30 minutes** without needing to understand the entire codebase.

## Architecture & Extension Points

Each pluggable component lives in its own isolated crate with a narrow trait and zero heavy dependencies:

| Extension Point | Crate | Trait | Files You Touch |
|---|---|---|---|
| **Detection Rule** (`PS009+`) | `crates/prefixscope-rules` | `CacheRule` | 1 new `.rs` file + 1 line in `registry.rs` + positive/negative tests |
| **LLM Provider** | `crates/prefixscope-providers` | `ProviderSpec` | 1 new `.rs` file + 1 line in `registry.rs` + fixture test |
| **Offline Trace Adapter** | `crates/prefixscope-harnesses` | `TraceAdapter` | 1 new `.rs` file + 1 line in `registry.rs` + sample trace test |
| **Report Renderer** | `crates/prefixscope-report` | `render_*` | 1 renderer module + test in `tests/renderers.rs` |
| **Python / pytest API** | `bindings/python` | PyO3 + `pytest11` | `src/lib.rs` / `python/prefixscope/` + `tests/test_prefixscope.py` |

For a step-by-step walkthrough with copy-paste code, see [`docs/add-a-rule-in-15-min.md`](docs/add-a-rule-in-15-min.md).  
Looking for a ready-to-claim starter issue? See [`docs/GOOD_FIRST_ISSUES.md`](docs/GOOD_FIRST_ISSUES.md).

## Local Development Setup

### Prerequisites

- **Rust stable** (MSRV 1.85, edition 2024) with `rustfmt` and `clippy`
- **Python 3.10+** with `pytest` (optional, for `bindings/python`)
- **maturin** (optional, for building the native PyO3 extension locally)

### Running Checks

```bash
# Format check
cargo fmt --all -- --check

# Strict Clippy (warnings are errors)
cargo clippy --workspace --all-targets -- -D warnings

# Run all Rust unit + integration + E2E tests (100% offline, deterministic)
cargo test --workspace

# Build release CLI and test against golden fixtures
cargo build --release -p prefixscope-cli
./target/release/prefixscope gate fixtures/healthy_anthropic.jsonl --min-hit-rate 0.90
```

### Python Package & `pytest` Tests

```bash
# Option A: Build native PyO3 extension (recommended on Linux/macOS/Windows MSVC)
maturin develop --manifest-path bindings/python/Cargo.toml
pytest bindings/python/tests -v

# Option B: Run directly against the local release CLI binary fallback (no maturin build needed)
cargo build --release -p prefixscope-cli
PYTHONPATH=bindings/python/python pytest bindings/python/tests -v
```

## Non-Negotiable Engineering Rules

1. **Zero `unsafe` in Rust workspace crates:** Root `Cargo.toml` enforces `unsafe_code = "forbid"`. Never relax this lint.
2. **Never commit secrets or live PII:** Every fixture in `fixtures/` and tests must use synthetic dummy tokens (e.g. `sk-ant-test-dummy`). Never paste production prompts or real API keys.
3. **100% deterministic offline tests:** `cargo test --workspace` and `pytest` must pass with zero outbound internet requests. Live proxy tests must use local loopback mock servers (`127.0.0.1:0`).
4. **Both positive and negative tests for every rule:** A new `CacheRule` PR must prove both that it catches the real bust pattern AND that it does not fire false positives on healthy multi-turn sessions or adjacent rules.
5. **Preserve wire JSON key order:** Core payloads use `serde_json` with `preserve_order`. Do not silently re-serialize wire payloads through `BTreeMap` unless writing an explicit canonicalizer.
6. **Saturating math & UTF-8-safe slicing:** Never panic on untrusted token counts, malformed JSONL lines, or multi-byte UTF-8 characters inside prompt snippets.

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] `cargo test --workspace` passes 100%
- [ ] Positive + negative regression tests added for your change
- [ ] `pytest bindings/python/tests -v` passes if touching CLI JSON output or `bindings/python/`
- [ ] Docs (`README.md`, rule/provider/adapter tables) updated if adding a user-visible feature

## License

By contributing to `prefixscope`, you agree that your contributions will be dual-licensed under the [MIT License](LICENSE-MIT) and [Apache License, Version 2.0](LICENSE-APACHE).
