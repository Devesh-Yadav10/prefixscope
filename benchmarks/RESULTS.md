# PrefixScope Benchmark Results

All numbers below were measured directly on local hardware by running `python benchmarks/run_benchmarks.py` against the release `prefixscope` binary (`lto = "thin"`, `codegen-units = 1`).

## Test Environment

- **Measured at:** 2026-12-30 09:02 UTC
- **Binary:** `prefixscope 0.1.0` (release profile)
- **Compiler:** `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **CPU:** 12th Gen Intel(R) Core(TM) i5-12500H (16 logical CPUs)
- **OS:** Windows 11 (AMD64)
- **Reproduce:** `python benchmarks/run_benchmarks.py --size-mb 25`

## 1. Engine Throughput & Streaming Proxy Latency (`prefixscope bench --size-mb 25`)

We report **both** the full-request JSON workload (raw JSON parsing + tokenization + recursive prefix diff + all 8 rules with real cache busts) and the pre-segmented `--hash-only` fast path separately so throughput numbers stay completely transparent.

| Benchmark | Measured Result | Throughput / Notes |
|---|---|---|
| **Offline Audit (Full-Request JSON + Diff + 8 Rules w/ busts)** | 161.11 ms (runs: 146.93 / 161.11 / 190.14 ms) | 155.2 MiB/s · 25.01 MiB (3256 lines, 543 sessions, 3256 turns, 1628 findings) · 100 MiB linear est: 644.27 ms (extrapolated from 25.01 MiB) |
| **Offline Audit (`--hash-only` + `item_hashes` w/ busts)** | 51.02 ms (runs: 50.65 / 51.02 / 56.72 ms) | 490.0 MiB/s · 25.00 MiB (20874 lines, 2088 sessions, 20874 turns, 2087 findings) · 100 MiB linear est: 204.08 ms (extrapolated from 25.00 MiB) |
| **Loopback Streaming SSE Proxy (E2E Delta Overhead, 60 iters)** | p50 = 0.198 ms   p95 = 0.211 ms | Direct: p50 = 0.140 ms   p95 = 0.306 ms vs Proxy: p50 = 0.338 ms   p95 = 0.517 ms |
| **Loopback Streaming SSE Proxy (Internal Processing Time)** | p50 = 0.060 ms   p95 = 0.088 ms (target < 2.000 ms) | Zero-copy SSE chunk pass-through with bounded 256 KiB tap |

### Raw `prefixscope bench` Output

```text
==============================================================================
 prefixscope Local Performance Benchmark (Honest Full + Hash-Only + Proxy)
==============================================================================
 [1/3] Offline Parallel Audit: Full-Request JSON + Diff + 8 Rules (w/ busts)
   Payload Size     : 25.01 MiB (3256 lines, 543 sessions, 3256 turns, 1628 findings)
   Median Elapsed   : 161.11 ms (runs: 146.93 / 161.11 / 190.14 ms)
   Throughput       : 155.2 MiB/s
   Linear 100MiB Est: 644.27 ms (extrapolated from 25.01 MiB)
------------------------------------------------------------------------------
 [2/3] Offline Parallel Audit: Hash-Only Fast Path (pre-segmented + item_hashes)
   Payload Size     : 25.00 MiB (20874 lines, 2088 sessions, 20874 turns, 2087 findings)
   Median Elapsed   : 51.02 ms (runs: 50.65 / 51.02 / 56.72 ms)
   Throughput       : 490.0 MiB/s
   Linear 100MiB Est: 204.08 ms (extrapolated from 25.00 MiB)
------------------------------------------------------------------------------
 [3/3] Local Loopback Streaming SSE Proxy (60 iterations)
   Direct Mock SSE  : p50 = 0.140 ms   p95 = 0.306 ms
   Through Proxy    : p50 = 0.338 ms   p95 = 0.517 ms
   E2E Delta Overhd : p50 = 0.198 ms   p95 = 0.211 ms
   Proxy Proc Time  : p50 = 0.060 ms   p95 = 0.088 ms (target < 2.000 ms)
==============================================================================
```

## 2. Controlled Multi-Turn MCP Agent Cost Impact (Before vs After)

Each scenario runs a **10-turn** Anthropic `claude-sonnet-4-5` MCP agent workload (~3,400-token prefix across 10 MCP tools + system policy, plus sliding message breakpoints) live through `prefixscope proxy` against a wire-exact loopback mock Anthropic SSE server (awarding `cache_read_input_tokens` strictly when forwarded prefix bytes up to a `cache_control` breakpoint match a prior turn). Pricing uses built-in `claude-sonnet-4-5` list rates ($3.00/MTok input, $3.75/MTok cache write, $0.30/MTok cache read).

Monthly savings projections multiply measured per-session input cost reduction by **30,000 sessions/month** (1,000 sessions/day).

| Scenario | Rule | Hit Rate (Before → After) | Findings (Before → After) | Session Input Cost (Before → After) | Measured Waste / Session (Before → After) | Projected Monthly Savings (30k sessions/mo) |
|---|---|---|---|---|---|---|
| MCP Tool JSON Key Drift (`--stabilize`) | `PS002` | 0.0% → **99.2%** (sim: 0.0% → 99.0%) | `PS002×9` → `0` | $0.2226 → **$0.0391** | $0.1231 → $0.0000 | **$5,506.30/mo** |
| Volatile Clock in System Prompt (Move to Tail) | `PS001` | 0.0% → **99.2%** (sim: 0.0% → 98.8%) | `PS001×9` → `0` | $0.2212 → **$0.0389** | $0.1226 → $0.0000 | **$5,468.34/mo** |
| Historical `tool_result` Mutation (Append-Only) | `PS005` | 51.0% → **91.8%** (sim: 47.7% → 91.9%) | `PS005×8` → `0` | $0.2221 → **$0.0802** | $0.1086 → $0.0000 | **$4,256.87/mo** |

### Notes on Controlled Scenarios

1. **MCP Tool JSON Key Drift (`PS002`) — Zero-Code Fix via `--stabilize`:** Running the identical unpatched 10-tool MCP agent through `prefixscope proxy --stabilize` deterministically canonicalizes tool schema object keys before forwarding upstream, recovering full prefix caching without modifying the agent or MCP servers.
2. **Volatile System Clock (`PS001`) — Prompt Fix:** Moving the per-turn UTC timestamp out of `$.system` into the latest appended user turn eliminates every cache bust across turns 1–9.
3. **Historical `tool_result` In-Place Mutation (`PS005`) — Append-Only Fix:** In a multi-turn coding agent carrying a ~2,100-token `tool_result` plus ~500 tokens/turn of conversation history, mutating `messages[2]` in place preserves the earlier `tools + system` breakpoint (~3,400 tokens) while busting all downstream conversation prefix blocks on every polling turn. Switching to append-only status messages restores full conversation KV-cache reuse.
