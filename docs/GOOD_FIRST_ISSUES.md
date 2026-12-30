# Good First Issues (15 Ready-to-Open Contributor Tickets)

Each issue below is scoped to a single isolated Rust file plus deterministic unit/fixture tests (15–45 minutes for an external contributor). See [`docs/add-a-rule-in-15-min.md`](add-a-rule-in-15-min.md) before starting.

---

## New Providers (`crates/prefixscope-providers`)

### 1. `[provider]: Add AWS Bedrock Converse API ProviderSpec`
- **Labels:** `good first issue`, `provider`, `enhancement`
- **Target file:** `crates/prefixscope-providers/src/bedrock.rs`
- **Scope:** Detect `/model/<id>/converse` and `/converse-stream` requests, extract `toolConfig -> system -> messages` prefix segments, parse explicit `cachePoint: {"type": "default"}` breakpoints (min 1,024/2,048/4,096 tokens depending on Claude/Nova model), and parse `usage.cacheReadInputTokens` / `usage.cacheWriteInputTokens` from JSON and event-stream payloads.
- **Done when:** Registered in `ProviderRegistry`, pricing entries added in `prefixscope-core/src/pricing.rs`, and positive/negative fixture tests pass in `crates/prefixscope-providers/tests/provider_fixtures.rs`.

### 2. `[provider]: Add DeepSeek Native Context Caching ProviderSpec`
- **Labels:** `good first issue`, `provider`, `enhancement`
- **Target file:** `crates/prefixscope-providers/src/deepseek.rs`
- **Scope:** Replace the current `"deepseek" -> "openai"` alias with a dedicated `DeepSeekProvider` modeling DeepSeek's 64-token KV-cache block alignment (`min_cacheable_tokens: 64`, `block_step_tokens: 64`), parsing `prompt_cache_hit_tokens` and `prompt_cache_miss_tokens` in addition to `prompt_tokens_details.cached_tokens`, and wiring accurate DeepSeek-V3 / R1 pricing.
- **Done when:** `deepseek-chat` and `deepseek-reasoner` wire payloads detect as `deepseek`, parse cache hit/miss usage accurately, and pass unit + integration tests.

### 3. `[provider]: Add Azure OpenAI Deployment Route Support`
- **Labels:** `good first issue`, `provider`, `enhancement`
- **Target file:** `crates/prefixscope-providers/src/azure_openai.rs`
- **Scope:** Support Azure OpenAI request paths (`/openai/deployments/<deployment>/chat/completions?api-version=...` and `/openai/v1/responses`), `api-key` header detection, 1,024-token min / 128-token block alignment, and `prompt_tokens_details.cached_tokens` extraction without breaking `OpenAiProvider`.
- **Done when:** Proxy + offline audit correctly classify Azure OpenAI deployment routes and redact the `api-key` header.

### 4. `[provider]: Add Moonshot Kimi / Qwen DashScope OpenAI-Compatible ProviderSpec`
- **Labels:** `good first issue`, `provider`, `enhancement`
- **Target file:** `crates/prefixscope-providers/src/dashscope.rs`
- **Scope:** Detect Alibaba DashScope (`qwen-*` explicit `cache_control` + implicit prefix caching) and extract `cached_tokens` / `cache_creation_input_tokens` fields accurately alongside model-specific thresholds.
- **Done when:** Segment extraction, alignment, and usage parsing pass fixture tests.

### 5. `[provider]: Add xAI Grok Prompt Caching ProviderSpec`
- **Labels:** `good first issue`, `provider`, `enhancement`
- **Target file:** `crates/prefixscope-providers/src/xai.rs`
- **Scope:** Detect `grok-*` requests on `/v1/chat/completions` and `/v1/responses`, model xAI automatic prompt caching thresholds, parse `prompt_tokens_details.cached_tokens`, and add `grok-3` / `grok-4` pricing entries.
- **Done when:** Fixture tests confirm accurate detection, hit-rate estimation, and USD waste calculation.

---

## New Trace Adapters (`crates/prefixscope-harnesses`)

### 6. `[adapter]: Add OpenTelemetry GenAI Semantic Conventions TraceAdapter`
- **Labels:** `good first issue`, `adapter`, `enhancement`
- **Target file:** `crates/prefixscope-harnesses/src/otel_genai.rs`
- **Scope:** Parse OTLP JSON/JSONL span exports using OpenTelemetry `gen_ai.*` attributes (`gen_ai.system`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.cache_read.input_tokens`, and `gen_ai.prompt` / input events) grouped by `trace_id` or `gen_ai.conversation.id`.
- **Done when:** Sample OTel JSONL fixture audits cleanly with accurate turn ordering and usage mapping.

### 7. `[adapter]: Add LangSmith / LangGraph Run Export TraceAdapter`
- **Labels:** `good first issue`, `adapter`, `enhancement`
- **Target file:** `crates/prefixscope-harnesses/src/langgraph.rs`
- **Scope:** Parse LangGraph/LangSmith JSONL LLM run exports (`run_type == "llm"`, `inputs.messages`, `extra.invocation_params.tools`, `outputs.llm_output.token_usage`) grouped by `session_id` / `thread_id`.
- **Done when:** Multi-turn LangGraph run export fixture parses into `NormalizedTurn`s and detects injected `PS001`/`PS002` regressions.

### 8. `[adapter]: Add PydanticAI / Logfire JSONL TraceAdapter`
- **Labels:** `good first issue`, `adapter`, `enhancement`
- **Target file:** `crates/prefixscope-harnesses/src/pydantic_ai.rs`
- **Scope:** Parse PydanticAI `ModelRequest` / `ModelResponse` JSONL transcripts (`parts`, `instructions`, `usage.cache_read_tokens`, `usage.cache_write_tokens`) into `NormalizedTurn` sequences.
- **Done when:** Sanitized PydanticAI multi-turn fixture audits with zero parse warnings and accurate cache hit metrics.

### 9. `[adapter]: Add Aider Chat History / LLM History Log TraceAdapter`
- **Labels:** `good first issue`, `adapter`, `enhancement`
- **Target file:** `crates/prefixscope-harnesses/src/aider.rs`
- **Scope:** Parse Aider `.aider.llm.history` or structured JSONL conversation logs into normalized turns, flagging `partial_prefix = true` when repo-map/system headers are omitted.
- **Done when:** Multi-turn Aider fixture parses cleanly and runs through `prefixscope audit` and `prefixscope report`.

### 10. `[adapter]: Add HAR (HTTP Archive 1.2) TraceAdapter`
- **Labels:** `good first issue`, `adapter`, `enhancement`
- **Target file:** `crates/prefixscope-harnesses/src/har.rs`
- **Scope:** Parse standard `.har` captures exported from Charles, mitmproxy, or browser DevTools (`log.entries[]` filtered to LLM API endpoints), automatically redacting `Authorization` / `x-api-key` headers and extracting request JSON + response usage.
- **Done when:** Sanitized HAR fixture parses end-to-end and passes secret-redaction checks.

---

## New Cache Rules (`crates/prefixscope-rules`)

### 11. `[rule]: PS009 — Unstable Tool Schema Description or Default Drift`
- **Labels:** `good first issue`, `rule`, `enhancement`
- **Target file:** `crates/prefixscope-rules/src/ps009_tool_description_drift.rs`
- **Scope:** Distinguish dynamic counts/status strings embedded inside tool `description` fields (e.g. `"Search 42 indexed files"` changing to `"Search 43 indexed files"`) from wholesale tool additions (`PS003`), providing targeted remediation to keep tool descriptions static.
- **Done when:** Positive + negative tests prove `PS009` catches dynamic tool descriptions without colliding with `PS002` or `PS003`.

### 12. `[rule]: PS010 — Missing Anthropic Explicit cache_control Breakpoint on Large Prefix`
- **Labels:** `good first issue`, `rule`, `enhancement`
- **Target file:** `crates/prefixscope-rules/src/ps010_missing_cache_control.rs`
- **Scope:** Emit a `Warning` when an Anthropic session (`provider == "anthropic"`, `partial_prefix == false`) has >= 2 turns with a stable prefix exceeding the model's `min_cacheable_tokens` threshold (1,024 / 2,048 / 4,096) yet defines zero `cache_control` breakpoints.
- **Done when:** Positive test fires on large unannotated Anthropic turns; negative tests verify silence on OpenAI/Gemini/vLLM and passive partial transcripts.

### 13. `[rule]: PS011 — Mixed-Model Switching Mid-Session`
- **Labels:** `good first issue`, `rule`, `enhancement`
- **Target file:** `crates/prefixscope-rules/src/ps011_model_switch.rs`
- **Scope:** Detect when consecutive turns in the same `session_id` switch `model` (e.g. `claude-sonnet-4-5` -> `claude-haiku-4-5` -> `claude-sonnet-4-5`), which partitions KV-cache namespaces per model and causes silent cache misses even when prompt bytes are identical.
- **Done when:** Positive + negative tests pass; emits `Warning` with estimated cold-recompute tokens.

### 14. `[rule]: PS012 — Non-Deterministic MCP Resource / File List Ordering in System Prompt`
- **Labels:** `good first issue`, `rule`, `enhancement`
- **Target file:** `crates/prefixscope-rules/src/ps012_unsorted_list_in_system.rs`
- **Scope:** Detect when `$.system` diverges between turns because the exact same set of bullet/newline items (e.g. open files, git status entries, or MCP resource URIs) was serialized in a different order (set-equal lines, different permutation), recommending deterministic sorting.
- **Done when:** Positive test catches permuted directory/resource listings; negative test avoids false positives on genuinely added/removed content (`PS004`).

### 15. `[rule]: PS013 — Volatile Request / Trace ID Injected in OpenAI prompt_cache_key or Metadata`
- **Labels:** `good first issue`, `rule`, `enhancement`
- **Target file:** `crates/prefixscope-rules/src/ps013_volatile_cache_key.rs`
- **Scope:** Inspect `raw_request.prompt_cache_key` (OpenAI) and `raw_request.cache_salt` (vLLM/SGLang) across consecutive turns in a session; emit an `Error` if a per-request UUID/nonce rotates the routing key between turns and defeats prefix cache affinity.
- **Done when:** Positive test catches rotating `prompt_cache_key` / `cache_salt`; negative test stays silent when the key stays stable across the session.
