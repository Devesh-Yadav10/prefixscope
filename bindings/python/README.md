# prefixscope (Python + pytest plugin)

Python bindings (PyO3) and `pytest` plugin for [`prefixscope`](https://github.com/FaqihMSY/prefixscope) — Wireshark, flamegraph, and CI regression gate for LLM prompt KV-cache in multi-turn AI agents.

## Quickstart

```python
import prefixscope

def test_agent_keeps_kv_cache(prefixscope_capture):
    with prefixscope_capture(provider="anthropic", min_hit_rate=0.85) as cap:
        run_multi_turn_agent(base_url=cap.url, turns=6)
    assert cap.hit_rate >= 0.85, cap.explain_failures()
    assert not cap.findings(codes=["PS001", "PS002", "PS004"])
```

## Offline Trace Audit & CI Gate

```python
import prefixscope

report = prefixscope.audit("fixtures/busted_mcp_session.jsonl")
print(f"Hit rate: {report.hit_rate:.1%}, wasted: ${report.wasted_usd:.4f}")

gate = prefixscope.gate(
    "fixtures/healthy_anthropic.jsonl",
    min_hit_rate=0.90,
    fail_on=["PS001", "PS002"],
)
assert gate.passed, gate.explain_failures()
```
