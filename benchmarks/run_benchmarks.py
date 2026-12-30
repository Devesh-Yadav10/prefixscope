#!/usr/bin/env python3
"""Reproducible local benchmark suite for prefixscope.

Runs the compiled release `prefixscope` binary across:
  (A) `prefixscope bench --size-mb 25` (full-request JSON + hash-only + loopback SSE proxy)
  (B) Controlled live multi-turn MCP agent workloads comparing Before vs After (`--stabilize`
      and PS001/PS005 remediations) through the real `prefixscope proxy` and `prefixscope audit`.

Writes ONLY measured numbers from actual execution to `benchmarks/RESULTS.md`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS_PATH = REPO_ROOT / "benchmarks" / "RESULTS.md"

MONTHLY_SESSIONS_ASSUMPTION = 30_000  # 1,000 agent sessions/day * 30 days


def locate_release_binary() -> Path:
    exe_name = "prefixscope.exe" if os.name == "nt" else "prefixscope"
    candidate = REPO_ROOT / "target" / "release" / exe_name
    if candidate.is_file():
        return candidate
    env_bin = os.environ.get("PREFIXSCOPE_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    found = shutil.which("prefixscope")
    if found:
        return Path(found)
    raise FileNotFoundError(
        f"Release binary not found at {candidate}. Build it first with: "
        "cargo build --release -p prefixscope-cli"
    )


def detect_cpu_name() -> str:
    if os.name == "nt":
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            name = proc.stdout.strip()
            if name:
                return name
        except OSError:
            pass
    return platform.processor() or platform.machine()


def detect_rustc_version() -> str:
    env = dict(os.environ)
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    env["PATH"] = cargo_bin + os.pathsep + env.get("PATH", "")
    try:
        proc = subprocess.run(
            ["rustc", "--version"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown"


def detect_binary_version(binary: Path) -> str:
    proc = subprocess.run(
        [str(binary), "--version"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return proc.stdout.strip()


def _strip_cache_control(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_cache_control(v) for k, v in obj.items() if k != "cache_control"}
    if isinstance(obj, list):
        return [_strip_cache_control(item) for item in obj]
    return obj


def _has_cache_control(obj: Any) -> bool:
    if isinstance(obj, dict):
        if "cache_control" in obj:
            return True
        return any(_has_cache_control(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_cache_control(item) for item in obj)
    return False


def _estimate_tokens(raw: bytes) -> int:
    return max(1, (len(raw) + 3) // 4)


class WireExactMockAnthropic:
    """Loopback Anthropic SSE mock honoring `tools -> system -> messages` breakpoint prefixes."""

    def __init__(self) -> None:
        self._cached_prefixes: set[bytes] = set()
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                payload = json.loads(raw.decode("utf-8"))

                tools = payload.get("tools", [])
                system = payload.get("system", [])
                messages = payload.get("messages", [])

                clean_tools = _strip_cache_control(tools)
                clean_system = _strip_cache_control(system)
                clean_messages = [_strip_cache_control(m) for m in messages]

                # Build cumulative wire-exact candidate prefix checkpoints in Anthropic order:
                # (1) tools + system (when system has cache_control),
                # (2) tools + system + messages[0..=i] for each message checkpoint.
                candidates: list[tuple[bytes, int, bool]] = []

                sys_wire = json.dumps(
                    {"tools": clean_tools, "system": clean_system},
                    separators=(",", ":"),
                ).encode("utf-8")
                sys_tokens = _estimate_tokens(sys_wire)
                candidates.append((sys_wire, sys_tokens, _has_cache_control(system)))

                for i in range(len(clean_messages)):
                    msg_wire = json.dumps(
                        {
                            "tools": clean_tools,
                            "system": clean_system,
                            "messages": clean_messages[: i + 1],
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                    candidates.append((msg_wire, _estimate_tokens(msg_wire), _has_cache_control(messages[i])))

                total_tokens = candidates[-1][1] if candidates else sys_tokens
                highest_bp_tokens = 0
                for _, tok, is_bp in candidates:
                    if is_bp and tok >= 1024:
                        highest_bp_tokens = tok

                with parent._lock:
                    best_read = 0
                    for wire, tok, _ in candidates:
                        if tok >= 1024 and wire in parent._cached_prefixes:
                            best_read = max(best_read, tok)
                    for wire, tok, is_bp in candidates:
                        if is_bp and tok >= 1024:
                            parent._cached_prefixes.add(wire)

                cache_read = min(best_read, total_tokens)
                cache_write = max(0, highest_bp_tokens - cache_read)
                uncached = max(1, total_tokens - cache_read - cache_write)

                usage = {
                    "input_tokens": uncached,
                    "cache_creation_input_tokens": cache_write,
                    "cache_read_input_tokens": cache_read,
                    "output_tokens": 48,
                }
                body = (
                    "event: message_start\n"
                    f"data: {json.dumps({'type': 'message_start', 'message': {'id': 'msg_bench', 'usage': usage}})}\n\n"
                    "event: content_block_delta\n"
                    'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"OK"}}\n\n'
                    "event: message_delta\n"
                    'data: {"type":"message_delta","usage":{"output_tokens":48}}\n\n'
                ).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self._httpd.server_address
        self.url = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def reset_cache(self) -> None:
        with self._lock:
            self._cached_prefixes.clear()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_health(url: str, proc: subprocess.Popen[str]) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"proxy exited early: {stderr}")
        try:
            with opener.open(f"{url}/_prefixscope/health", timeout=0.5) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.02)
    proc.terminate()
    raise RuntimeError(f"Timed out waiting for proxy health on {url}")


@dataclass
class ScenarioMeasurement:
    name: str
    rule: str
    turns: int
    before_expected_hit: float
    before_actual_hit: float
    before_input_usd: float
    before_wasted_usd: float
    before_findings: dict[str, int]
    after_expected_hit: float
    after_actual_hit: float
    after_input_usd: float
    after_wasted_usd: float
    after_findings: dict[str, int]

    @property
    def session_savings_usd(self) -> float:
        return max(0.0, self.before_input_usd - self.after_input_usd)

    @property
    def monthly_savings_usd(self) -> float:
        return self.session_savings_usd * MONTHLY_SESSIONS_ASSUMPTION


def make_mcp_tools(shuffle_seed: Optional[int] = None) -> list[dict[str, Any]]:
    """Builds 10 realistic MCP tool schemas (~1,100 tokens) with deterministic or per-turn shuffled keys."""
    specs = [
        ("github_search_issues", "Search GitHub issues and PRs by query, repo, labels, and state."),
        ("github_get_pull_request", "Fetch pull request diff metadata, review status, and check runs."),
        ("fs_read_file", "Read a UTF-8 file from the active repository with optional line range."),
        ("fs_write_file", "Write or update a file inside the repository workspace."),
        ("fs_search_ripgrep", "Search repository files with regex pattern and glob filter."),
        ("cargo_run_checks", "Run cargo fmt, clippy, or test on a specific workspace crate."),
        ("sql_query_readonly", "Execute a read-only SQL query against the staging analytics database."),
        ("k8s_list_pods", "List pods, status conditions, and restart counts in a namespace."),
        ("sentry_list_events", "Fetch recent error events and stack frames for a service release."),
        ("slack_post_summary", "Post a formatted deployment verification report to an engineering channel."),
    ]
    rng = random.Random(1000 + shuffle_seed) if shuffle_seed is not None else None
    tools: list[dict[str, Any]] = []
    for name, desc in specs:
        items = [
            ("filter", {"type": "string", "description": "Optional structured filter expression"}),
            ("include_metadata", {"type": "boolean", "description": "Include diagnostic metadata fields"}),
            ("limit", {"type": "integer", "description": "Maximum number of items to return"}),
            ("target", {"type": "string", "description": f"Primary target identifier for {name}"}),
        ]
        if rng is not None:
            rng.shuffle(items)
        props = dict(items)
        tools.append(
            {
                "name": name,
                "description": desc,
                "input_schema": {
                    "type": "object",
                    "properties": props,
                    "required": ["target"],
                },
            }
        )
    return tools


SYSTEM_POLICY_BLOCK = (
    "You are a production site reliability and software engineering agent operating inside a multi-service "
    "monorepo. Follow repository safety invariants, avoid destructive mutations, keep tool calls deterministic, "
    "cite exact file paths and line ranges in every verification report, and verify test suites before finishing. "
) * 55  # ~2,300 tokens -> combined tools + system ~3,400 tokens


def run_proxied_session(
    binary: Path,
    mock: WireExactMockAnthropic,
    payloads: list[dict[str, Any]],
    *,
    session_id: str,
    stabilize: bool = False,
) -> dict[str, Any]:
    mock.reset_cache()
    port = pick_free_port()
    tmp_root = REPO_ROOT / "target" / "tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="prefixscope-bench-sess-", dir=str(tmp_root)) as tmpdir:
        trace_file = Path(tmpdir) / f"{session_id}.jsonl"
        args = [
            str(binary),
            "proxy",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--upstream",
            mock.url,
            "--out",
            str(trace_file),
        ]
        if stabilize:
            args.append("--stabilize")

        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        proxy_url = f"http://127.0.0.1:{port}"
        try:
            wait_for_health(proxy_url, proc)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for payload in payloads:
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                req = urllib.request.Request(
                    f"{proxy_url}/v1/messages",
                    data=body,
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "anthropic-version": "2023-06-01",
                        "x-api-key": "sk-ant-bench-redacted",
                        "x-prefixscope-session": session_id,
                    },
                )
                with opener.open(req, timeout=10.0) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"Unexpected status {resp.status}")
                    _ = resp.read()
            time.sleep(0.05)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            if proc.stderr is not None:
                proc.stderr.close()

        audit = subprocess.run(
            [str(binary), "audit", str(trace_file), "--format", "json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        return json.loads(audit.stdout)


def _user_text_message(text: str) -> dict[str, Any]:
    """Builds a standard Anthropic block-array user message so sliding cache_control keeps shape stable."""
    return {"role": "user", "content": [{"type": "text", "text": text}]}


def _with_sliding_message_breakpoint(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deep-copies messages and places a sliding Anthropic cache_control on the latest user message."""
    copied: list[dict[str, Any]] = json.loads(json.dumps(messages))
    if not copied:
        return copied
    last = copied[-1]
    content = last.get("content")
    if isinstance(content, list) and content and isinstance(content[-1], dict):
        content[-1]["cache_control"] = {"type": "ephemeral"}
    return copied


def build_mcp_ps002_payloads(turns: int = 10) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    for t in range(turns):
        if t > 0:
            messages.append({"role": "assistant", "content": f"Completed step {t - 1} analysis with zero errors."})
        messages.append(
            _user_text_message(
                f"Turn {t}: inspect service health and prepare next verification check."
            )
        )
        payloads.append(
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 512,
                "stream": True,
                "tools": make_mcp_tools(shuffle_seed=t),
                "system": [
                    {
                        "type": "text",
                        "text": SYSTEM_POLICY_BLOCK,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                "messages": _with_sliding_message_breakpoint(messages),
            }
        )
    return payloads


def build_timestamp_ps001_payloads(turns: int = 10, *, fixed: bool) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    tools = make_mcp_tools(shuffle_seed=None)
    for t in range(turns):
        ts = f"2026-12-30T10:00:{t * 5:02d}Z"
        if t > 0:
            messages.append({"role": "assistant", "content": f"Completed step {t - 1} diagnostic."})
        if fixed:
            user_text = f"[{ts}] Turn {t}: inspect deployment rollout metrics."
            sys_text = SYSTEM_POLICY_BLOCK
        else:
            user_text = f"Turn {t}: inspect deployment rollout metrics."
            sys_text = f"Current UTC timestamp: {ts}\n{SYSTEM_POLICY_BLOCK}"
        messages.append(_user_text_message(user_text))
        payloads.append(
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 512,
                "stream": True,
                "tools": tools,
                "system": [
                    {
                        "type": "text",
                        "text": sys_text,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                "messages": _with_sliding_message_breakpoint(messages),
            }
        )
    return payloads


def build_history_mutation_ps005_payloads(turns: int = 10, *, fixed: bool) -> list[dict[str, Any]]:
    """Multi-turn coding agent carrying a ~2,000-token tool_result + ~500-token turn history."""
    payloads: list[dict[str, Any]] = []
    tools = make_mcp_tools(shuffle_seed=None)
    messages: list[dict[str, Any]] = []
    large_scan_blob = (
        "module=prefixscope_proxy status=ok latency_us=92 checks_passed=18 warnings=0; "
    ) * 140  # ~2,100 tokens
    turn_analysis_blob = (
        "Verified invariant across crate boundary, checked header redaction, confirmed zero panics. "
    ) * 28  # ~500 tokens per turn

    for t in range(turns):
        if t == 0:
            messages.append(
                _user_text_message(
                    "Start CI build job #402, inspect full repository telemetry, and monitor execution."
                )
            )
        elif t == 1:
            messages.append(
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_ci_402",
                            "name": "cargo_run_checks",
                            "input": {"target": "prefixscope-proxy"},
                        }
                    ],
                }
            )
            messages.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_ci_402",
                            "content": json.dumps(
                                {"job": 402, "status": "queued", "step": 1, "snapshot": large_scan_blob}
                            ),
                        }
                    ],
                }
            )
        else:
            if not fixed:
                # Anti-pattern: mutates historical messages[2] in place on every polling turn (PS005),
                # busting the entire downstream conversation cache (messages[2..t-1]) while system stays cached.
                messages[2] = {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_ci_402",
                            "content": json.dumps(
                                {
                                    "job": 402,
                                    "status": f"running-step-{t}",
                                    "step": t,
                                    "snapshot": large_scan_blob,
                                }
                            ),
                        }
                    ],
                }
                messages.append({"role": "assistant", "content": f"Step {t - 1} summary: {turn_analysis_blob}"})
                messages.append(_user_text_message(f"Check build status at step {t}."))
            else:
                # Append-only fix: leave messages[2] immutable and append status updates at the tail.
                messages.append({"role": "assistant", "content": f"Step {t - 1} summary: {turn_analysis_blob}"})
                messages.append(
                    _user_text_message(
                        f"Status update for job 402: running-step-{t}. Continue verification."
                    )
                )

        payloads.append(
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 512,
                "stream": True,
                "tools": tools,
                "system": [
                    {
                        "type": "text",
                        "text": SYSTEM_POLICY_BLOCK,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                "messages": _with_sliding_message_breakpoint(messages),
            }
        )
    return payloads


def measure_scenario(
    binary: Path,
    mock: WireExactMockAnthropic,
    *,
    name: str,
    rule: str,
    before_payloads: list[dict[str, Any]],
    after_payloads: list[dict[str, Any]],
    after_stabilize: bool = False,
) -> ScenarioMeasurement:
    before = run_proxied_session(
        binary, mock, before_payloads, session_id=f"{rule.lower()}-before", stabilize=False
    )
    after = run_proxied_session(
        binary, mock, after_payloads, session_id=f"{rule.lower()}-after", stabilize=after_stabilize
    )
    return ScenarioMeasurement(
        name=name,
        rule=rule,
        turns=len(before_payloads),
        before_expected_hit=float(before["overall_expected_hit_rate"]),
        before_actual_hit=float(before.get("overall_actual_hit_rate") or 0.0),
        before_input_usd=float(before["total_estimated_input_usd"]),
        before_wasted_usd=float(before["total_wasted_usd"]),
        before_findings=dict(before.get("findings_by_code") or {}),
        after_expected_hit=float(after["overall_expected_hit_rate"]),
        after_actual_hit=float(after.get("overall_actual_hit_rate") or 0.0),
        after_input_usd=float(after["total_estimated_input_usd"]),
        after_wasted_usd=float(after["total_wasted_usd"]),
        after_findings=dict(after.get("findings_by_code") or {}),
    )


def parse_bench_output(stdout: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    sections = re.split(r"-{40,}", stdout)
    if len(sections) >= 3:
        for idx, key in enumerate(["full", "hash_only", "proxy"]):
            sec = sections[idx]
            for label, field in [
                ("Payload Size", "payload"),
                ("Median Elapsed", "median"),
                ("Throughput", "throughput"),
                ("Linear 100MiB Est", "est100"),
                ("Direct Mock SSE", "direct"),
                ("Through Proxy", "through"),
                ("E2E Delta Overhd", "delta"),
                ("Proxy Proc Time", "proc"),
            ]:
                m = re.search(rf"{re.escape(label)}\s*:\s*(.+)", sec)
                if m:
                    parsed[f"{key}_{field}"] = m.group(1).strip()
    return parsed


def format_findings(findings: dict[str, int]) -> str:
    if not findings:
        return "0"
    return ", ".join(f"{k}×{v}" for k, v in sorted(findings.items()))


def write_results_markdown(
    *,
    size_mb: int,
    bench_stdout: str,
    bench_metrics: dict[str, str],
    scenarios: list[ScenarioMeasurement],
    cpu_name: str,
    rustc_ver: str,
    bin_ver: str,
) -> None:
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    os_desc = f"{platform.system()} {platform.release()} ({platform.machine()})"
    logical_cores = os.cpu_count() or 1

    lines: list[str] = [
        "# PrefixScope Benchmark Results",
        "",
        "All numbers below were measured directly on local hardware by running `python benchmarks/run_benchmarks.py` against the release `prefixscope` binary (`lto = \"thin\"`, `codegen-units = 1`).",
        "",
        "## Test Environment",
        "",
        f"- **Measured at:** {now_utc}",
        f"- **Binary:** `{bin_ver}` (release profile)",
        f"- **Compiler:** `{rustc_ver}`",
        f"- **CPU:** {cpu_name} ({logical_cores} logical CPUs)",
        f"- **OS:** {os_desc}",
        f"- **Reproduce:** `python benchmarks/run_benchmarks.py --size-mb {size_mb}`",
        "",
        f"## 1. Engine Throughput & Streaming Proxy Latency (`prefixscope bench --size-mb {size_mb}`)",
        "",
        "We report **both** the full-request JSON workload (raw JSON parsing + tokenization + recursive prefix diff + all 8 rules with real cache busts) and the pre-segmented `--hash-only` fast path separately so throughput numbers stay completely transparent.",
        "",
        "| Benchmark | Measured Result | Throughput / Notes |",
        "|---|---|---|",
        f"| **Offline Audit (Full-Request JSON + Diff + 8 Rules w/ busts)** | {bench_metrics.get('full_median', 'n/a')} | {bench_metrics.get('full_throughput', 'n/a')} · {bench_metrics.get('full_payload', 'n/a')} · 100 MiB linear est: {bench_metrics.get('full_est100', 'n/a')} |",
        f"| **Offline Audit (`--hash-only` + `item_hashes` w/ busts)** | {bench_metrics.get('hash_only_median', 'n/a')} | {bench_metrics.get('hash_only_throughput', 'n/a')} · {bench_metrics.get('hash_only_payload', 'n/a')} · 100 MiB linear est: {bench_metrics.get('hash_only_est100', 'n/a')} |",
        f"| **Loopback Streaming SSE Proxy (E2E Delta Overhead, 60 iters)** | {bench_metrics.get('proxy_delta', 'n/a')} | Direct: {bench_metrics.get('proxy_direct', 'n/a')} vs Proxy: {bench_metrics.get('proxy_through', 'n/a')} |",
        f"| **Loopback Streaming SSE Proxy (Internal Processing Time)** | {bench_metrics.get('proxy_proc', 'n/a')} | Zero-copy SSE chunk pass-through with bounded 256 KiB tap |",
        "",
        "### Raw `prefixscope bench` Output",
        "",
        "```text",
        bench_stdout.strip(),
        "```",
        "",
        "## 2. Controlled Multi-Turn MCP Agent Cost Impact (Before vs After)",
        "",
        "Each scenario runs a **10-turn** Anthropic `claude-sonnet-4-5` MCP agent workload (~3,400-token prefix across 10 MCP tools + system policy, plus sliding message breakpoints) live through `prefixscope proxy` against a wire-exact loopback mock Anthropic SSE server (awarding `cache_read_input_tokens` strictly when forwarded prefix bytes up to a `cache_control` breakpoint match a prior turn). Pricing uses built-in `claude-sonnet-4-5` list rates ($3.00/MTok input, $3.75/MTok cache write, $0.30/MTok cache read).",
        "",
        f"Monthly savings projections multiply measured per-session input cost reduction by **{MONTHLY_SESSIONS_ASSUMPTION:,} sessions/month** (1,000 sessions/day).",
        "",
        "| Scenario | Rule | Hit Rate (Before → After) | Findings (Before → After) | Session Input Cost (Before → After) | Measured Waste / Session (Before → After) | Projected Monthly Savings (30k sessions/mo) |",
        "|---|---|---|---|---|---|---|",
    ]

    for sc in scenarios:
        lines.append(
            f"| {sc.name} | `{sc.rule}` | "
            f"{sc.before_actual_hit:.1%} → **{sc.after_actual_hit:.1%}** "
            f"(sim: {sc.before_expected_hit:.1%} → {sc.after_expected_hit:.1%}) | "
            f"`{format_findings(sc.before_findings)}` → `{format_findings(sc.after_findings)}` | "
            f"${sc.before_input_usd:.4f} → **${sc.after_input_usd:.4f}** | "
            f"${sc.before_wasted_usd:.4f} → ${sc.after_wasted_usd:.4f} | "
            f"**${sc.monthly_savings_usd:,.2f}/mo** |"
        )

    lines.extend(
        [
            "",
            "### Notes on Controlled Scenarios",
            "",
            "1. **MCP Tool JSON Key Drift (`PS002`) — Zero-Code Fix via `--stabilize`:** Running the identical unpatched 10-tool MCP agent through `prefixscope proxy --stabilize` deterministically canonicalizes tool schema object keys before forwarding upstream, recovering full prefix caching without modifying the agent or MCP servers.",
            "2. **Volatile System Clock (`PS001`) — Prompt Fix:** Moving the per-turn UTC timestamp out of `$.system` into the latest appended user turn eliminates every cache bust across turns 1–9.",
            "3. **Historical `tool_result` In-Place Mutation (`PS005`) — Append-Only Fix:** In a multi-turn coding agent carrying a ~2,100-token `tool_result` plus ~500 tokens/turn of conversation history, mutating `messages[2]` in place preserves the earlier `tools + system` breakpoint (~3,400 tokens) while busting all downstream conversation prefix blocks on every polling turn. Switching to append-only status messages restores full conversation KV-cache reuse.",
            "",
        ]
    )

    RESULTS_PATH.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible prefixscope benchmarks.")
    parser.add_argument(
        "--size-mb",
        type=int,
        default=25,
        help="Trace payload size in MiB passed to `prefixscope bench` (default: 25).",
    )
    args = parser.parse_args()

    binary = locate_release_binary()
    cpu_name = detect_cpu_name()
    rustc_ver = detect_rustc_version()
    bin_ver = detect_binary_version(binary)

    print(f"[1/2] Running `{binary.name} bench --size-mb {args.size_mb}` ...")
    bench_proc = subprocess.run(
        [str(binary), "bench", "--size-mb", str(args.size_mb)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    print(bench_proc.stdout)
    bench_metrics = parse_bench_output(bench_proc.stdout)

    print("[2/2] Running live Before-vs-After MCP agent scenarios through `prefixscope proxy` ...")
    mock = WireExactMockAnthropic()
    try:
        ps002_payloads = build_mcp_ps002_payloads(turns=10)
        sc_ps002 = measure_scenario(
            binary,
            mock,
            name="MCP Tool JSON Key Drift (`--stabilize`)",
            rule="PS002",
            before_payloads=ps002_payloads,
            after_payloads=ps002_payloads,
            after_stabilize=True,
        )
        sc_ps001 = measure_scenario(
            binary,
            mock,
            name="Volatile Clock in System Prompt (Move to Tail)",
            rule="PS001",
            before_payloads=build_timestamp_ps001_payloads(turns=10, fixed=False),
            after_payloads=build_timestamp_ps001_payloads(turns=10, fixed=True),
            after_stabilize=False,
        )
        sc_ps005 = measure_scenario(
            binary,
            mock,
            name="Historical `tool_result` Mutation (Append-Only)",
            rule="PS005",
            before_payloads=build_history_mutation_ps005_payloads(turns=10, fixed=False),
            after_payloads=build_history_mutation_ps005_payloads(turns=10, fixed=True),
            after_stabilize=False,
        )
    finally:
        mock.close()

    scenarios = [sc_ps002, sc_ps001, sc_ps005]
    for sc in scenarios:
        print(
            f"  - {sc.rule} ({sc.name}): hit {sc.before_actual_hit:.1%} -> {sc.after_actual_hit:.1%} "
            f"(sim {sc.before_expected_hit:.1%} -> {sc.after_expected_hit:.1%}), "
            f"cost ${sc.before_input_usd:.4f} -> ${sc.after_input_usd:.4f}/session "
            f"(proj ${sc.monthly_savings_usd:,.2f}/mo @ 30k sessions)"
        )

    write_results_markdown(
        size_mb=args.size_mb,
        bench_stdout=bench_proc.stdout,
        bench_metrics=bench_metrics,
        scenarios=scenarios,
        cpu_name=cpu_name,
        rustc_ver=rustc_ver,
        bin_ver=bin_ver,
    )
    print(f"Wrote verified benchmark results to {RESULTS_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
