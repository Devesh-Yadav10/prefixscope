from __future__ import annotations

import shutil
import tempfile
import weakref
from pathlib import Path
from typing import Iterable, Optional

from ._backend import (
    ProxyBackendSession,
    audit_paths,
    gate_paths,
    normalize_paths,
    render_report_html,
    stabilize_payload,
    start_proxy_session,
    validate_options,
)
from .types import AuditResult, Finding, GateResult, TurnReport


def _cleanup_temp_dir(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)


class CaptureHandle:
    """Context manager running a live local `prefixscope` streaming proxy for tests & agents."""

    def __init__(
        self,
        *,
        provider: str = "auto",
        upstream: Optional[str] = None,
        min_hit_rate: Optional[float] = None,
        fail_on: Optional[str | Iterable[str]] = None,
        max_wasted_usd: Optional[float] = None,
        stabilize: bool = False,
        sort_tools: bool = False,
        hash_only: bool = False,
        trace_out: Optional[str | Path] = None,
        kv_block_size: int = 16,
        host: str = "127.0.0.1",
        port: int = 0,
        allow_non_loopback: bool = False,
        enforce: bool = False,
    ) -> None:
        norm_provider, norm_kv_block_size, norm_min_hit_rate, norm_max_wasted_usd, norm_fail_on = (
            validate_options(
                provider=provider,
                kv_block_size=kv_block_size,
                min_hit_rate=min_hit_rate,
                max_wasted_usd=max_wasted_usd,
                fail_on=fail_on,
            )
        )

        self._provider = norm_provider
        self._upstream = upstream
        self._min_hit_rate = norm_min_hit_rate
        self._fail_on = norm_fail_on
        self._max_wasted_usd = norm_max_wasted_usd
        self._stabilize = stabilize
        self._sort_tools = sort_tools
        self._hash_only = hash_only
        self._kv_block_size = norm_kv_block_size
        self._host = host
        self._port = port
        self._allow_non_loopback = allow_non_loopback
        self._enforce = enforce

        self._temp_dir: Optional[str] = None
        if trace_out is not None:
            self._trace_path: Path = Path(trace_out)
        else:
            self._temp_dir = tempfile.mkdtemp(prefix="prefixscope-cap-")
            weakref.finalize(self, _cleanup_temp_dir, self._temp_dir)
            self._trace_path = Path(self._temp_dir) / "capture.prefixscope.jsonl"

        self._session: Optional[ProxyBackendSession] = None
        self._result: Optional[AuditResult] = None
        self._active = False

    def __enter__(self) -> CaptureHandle:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.stop()
        if exc_type is None and self._enforce and not self.passed:
            raise AssertionError(self.explain_failures())

    def start(self) -> CaptureHandle:
        if self._active:
            return self
        self._session = start_proxy_session(
            provider=self._provider,
            upstream=self._upstream,
            stabilize=self._stabilize,
            sort_tools=self._sort_tools,
            hash_only=self._hash_only,
            trace_out=self._trace_path,
            host=self._host,
            port=self._port,
            allow_non_loopback=self._allow_non_loopback,
        )
        self._active = True
        return self

    def stop(self) -> AuditResult:
        if not self._active or self._session is None:
            return self._current_result()
        self._active = False
        raw = self._session.stop_and_collect(
            provider=self._provider,
            kv_block_size=self._kv_block_size,
        )
        if raw is None:
            self._result = AuditResult.empty(provider=self._provider)
        else:
            source_paths = [str(self._trace_path)] if self._trace_path.is_file() else []
            self._result = AuditResult.from_dict(
                raw,
                source_paths=source_paths,
                provider_override=self._provider,
                kv_block_size=self._kv_block_size,
            )
        return self._result

    def _current_result(self) -> AuditResult:
        if self._result is not None:
            return self._result
        if self._active and self._session is not None:
            raw = self._session.snapshot_dict(
                provider=self._provider,
                kv_block_size=self._kv_block_size,
            )
            if raw is not None:
                source_paths = [str(self._trace_path)] if self._trace_path.is_file() else []
                return AuditResult.from_dict(
                    raw,
                    source_paths=source_paths,
                    provider_override=self._provider,
                    kv_block_size=self._kv_block_size,
                )
        return AuditResult.empty(provider=self._provider)

    @property
    def url(self) -> str:
        if self._session is None:
            raise RuntimeError("CaptureHandle has not been started yet; use `with prefixscope.capture(...) as cap:`")
        return self._session.url

    @property
    def trace_path(self) -> Path:
        return self._trace_path

    @property
    def audit_result(self) -> AuditResult:
        return self._current_result()

    @property
    def total_turns(self) -> int:
        return self._current_result().total_turns

    @property
    def turns(self) -> list[TurnReport]:
        return self._current_result().turns

    @property
    def expected_hit_rate(self) -> float:
        return self._current_result().expected_hit_rate

    @property
    def actual_hit_rate(self) -> Optional[float]:
        return self._current_result().actual_hit_rate

    @property
    def hit_rate(self) -> float:
        return self._current_result().hit_rate

    @property
    def wasted_usd(self) -> float:
        return self._current_result().wasted_usd

    @property
    def saved_usd(self) -> float:
        return self._current_result().saved_usd

    @property
    def passed(self) -> bool:
        res = self._current_result()
        if self._min_hit_rate is not None and res.hit_rate + 1e-9 < self._min_hit_rate:
            return False
        if self._max_wasted_usd is not None and res.wasted_usd > self._max_wasted_usd + 1e-12:
            return False
        if self._fail_on and res.findings(codes=self._fail_on):
            return False
        return True

    def findings(self, codes: Optional[str | Iterable[str]] = None) -> list[Finding]:
        return self._current_result().findings(codes=codes)

    def explain_failures(self) -> str:
        res = self._current_result()
        if res.total_turns == 0:
            return (
                f"prefixscope captured 0 LLM turns on {self._session.url if self._session else 'inactive proxy'}. "
                "Verify your agent SDK pointed base_url to cap.url."
            )
        return res.explain_failures(
            min_hit_rate=self._min_hit_rate,
            fail_on=self._fail_on,
            max_wasted_usd=self._max_wasted_usd,
        )

    def assert_healthy(
        self,
        *,
        min_hit_rate: Optional[float] = None,
        fail_on: Optional[str | Iterable[str]] = None,
        max_wasted_usd: Optional[float] = None,
    ) -> None:
        _, _, norm_min_hit_rate, norm_max_wasted_usd, norm_fail_on = validate_options(
            min_hit_rate=min_hit_rate,
            max_wasted_usd=max_wasted_usd,
            fail_on=fail_on,
        )
        res = self._current_result()
        target_min = self._min_hit_rate if min_hit_rate is None else norm_min_hit_rate
        target_fail_on = self._fail_on if fail_on is None else norm_fail_on
        target_max_waste = self._max_wasted_usd if max_wasted_usd is None else norm_max_wasted_usd
        ok = True
        if target_min is not None and res.hit_rate + 1e-9 < target_min:
            ok = False
        if target_max_waste is not None and res.wasted_usd > target_max_waste + 1e-12:
            ok = False
        if target_fail_on and res.findings(codes=target_fail_on):
            ok = False
        if not ok:
            raise AssertionError(
                res.explain_failures(
                    min_hit_rate=target_min,
                    fail_on=target_fail_on,
                    max_wasted_usd=target_max_waste,
                )
            )

    def save_report(self, path: str | Path) -> Path:
        res = self._current_result()
        if res.total_turns == 0:
            raise ValueError("cannot save HTML report because 0 LLM turns were captured")
        return res.save_report(path)


def capture(
    *,
    provider: str = "auto",
    upstream: Optional[str] = None,
    min_hit_rate: Optional[float] = None,
    fail_on: Optional[str | Iterable[str]] = None,
    max_wasted_usd: Optional[float] = None,
    stabilize: bool = False,
    sort_tools: bool = False,
    hash_only: bool = False,
    trace_out: Optional[str | Path] = None,
    kv_block_size: int = 16,
    host: str = "127.0.0.1",
    port: int = 0,
    allow_non_loopback: bool = False,
    enforce: bool = False,
) -> CaptureHandle:
    """Starts a local transparent KV-cache inspection proxy as a context manager."""
    return CaptureHandle(
        provider=provider,
        upstream=upstream,
        min_hit_rate=min_hit_rate,
        fail_on=fail_on,
        max_wasted_usd=max_wasted_usd,
        stabilize=stabilize,
        sort_tools=sort_tools,
        hash_only=hash_only,
        trace_out=trace_out,
        kv_block_size=kv_block_size,
        host=host,
        port=port,
        allow_non_loopback=allow_non_loopback,
        enforce=enforce,
    )


def audit(
    paths: str | Path | Iterable[str | Path],
    *,
    provider: str = "auto",
    kv_block_size: int = 16,
) -> AuditResult:
    """Audits one or more JSONL/JSON trace files or directories offline in parallel."""
    normalized = normalize_paths(paths)
    norm_provider, norm_kv_block_size, _, _, _ = validate_options(
        provider=provider,
        kv_block_size=kv_block_size,
    )
    data = audit_paths(normalized, provider=norm_provider, kv_block_size=norm_kv_block_size)
    return AuditResult.from_dict(
        data,
        source_paths=normalized,
        provider_override=norm_provider,
        kv_block_size=norm_kv_block_size,
    )


def gate(
    paths: str | Path | Iterable[str | Path],
    *,
    min_hit_rate: float = 0.80,
    fail_on: Optional[str | Iterable[str]] = None,
    max_wasted_usd: Optional[float] = None,
    provider: str = "auto",
    kv_block_size: int = 16,
) -> GateResult:
    """Evaluates CI KV-cache regression thresholds against recorded trace files."""
    normalized = normalize_paths(paths)
    norm_provider, norm_kv_block_size, norm_min_hit_rate, norm_max_wasted_usd, codes = (
        validate_options(
            provider=provider,
            kv_block_size=kv_block_size,
            min_hit_rate=min_hit_rate,
            max_wasted_usd=max_wasted_usd,
            fail_on=fail_on,
        )
    )
    assert norm_min_hit_rate is not None
    data = gate_paths(
        normalized,
        min_hit_rate=norm_min_hit_rate,
        fail_on=codes,
        max_wasted_usd=norm_max_wasted_usd,
        provider=norm_provider,
        kv_block_size=norm_kv_block_size,
    )
    return GateResult.from_dict(
        data,
        min_hit_rate=norm_min_hit_rate,
        max_wasted_usd=norm_max_wasted_usd,
        fail_on=codes,
        source_paths=normalized,
        provider_override=norm_provider,
        kv_block_size=norm_kv_block_size,
    )


def render_report(
    paths: str | Path | Iterable[str | Path],
    *,
    provider: str = "auto",
    kv_block_size: int = 16,
) -> str:
    """Returns standalone zero-CDN HTML Prefix Stability Flamegraph markup for `paths`."""
    normalized = normalize_paths(paths)
    norm_provider, norm_kv_block_size, _, _, _ = validate_options(
        provider=provider,
        kv_block_size=kv_block_size,
    )
    return render_report_html(normalized, provider=norm_provider, kv_block_size=norm_kv_block_size)


def stabilize(payload: dict[str, object], *, sort_tools: bool = False) -> dict[str, object]:
    """Deterministically canonicalizes tool JSON key order without altering prompt text."""
    return stabilize_payload(payload, sort_tools=sort_tools)
