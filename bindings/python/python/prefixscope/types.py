from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional


@dataclass(frozen=True)
class Divergence:
    byte_offset: int
    token_offset: int
    json_path: str
    segment_kind: str
    before_snippet: str
    after_snippet: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Divergence:
        return cls(
            byte_offset=int(data.get("byte_offset", 0)),
            token_offset=int(data.get("token_offset", 0)),
            json_path=str(data.get("json_path", "")),
            segment_kind=str(data.get("segment_kind", "")),
            before_snippet=str(data.get("before_snippet", "")),
            after_snippet=str(data.get("after_snippet", "")),
        )


@dataclass(frozen=True)
class CacheUsage:
    total_input_tokens: int
    cache_read_tokens: int
    cache_write_tokens: int
    output_tokens: int

    @property
    def hit_rate(self) -> float:
        if self.total_input_tokens <= 0:
            return 0.0
        return max(0.0, min(1.0, self.cache_read_tokens / self.total_input_tokens))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CacheUsage:
        return cls(
            total_input_tokens=int(data.get("total_input_tokens", 0)),
            cache_read_tokens=int(data.get("cache_read_tokens", 0)),
            cache_write_tokens=int(data.get("cache_write_tokens", 0)),
            output_tokens=int(data.get("output_tokens", 0)),
        )


@dataclass(frozen=True)
class Finding:
    rule_code: str
    rule_name: str
    severity: str
    json_path: str
    explanation: str
    remediation: str
    estimated_wasted_tokens: int
    turn_index: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any], turn_index: int = 0) -> Finding:
        return cls(
            rule_code=str(data.get("rule_code", "")),
            rule_name=str(data.get("rule_name", "")),
            severity=str(data.get("severity", "warning")),
            json_path=str(data.get("json_path", "")),
            explanation=str(data.get("explanation", "")),
            remediation=str(data.get("remediation", "")),
            estimated_wasted_tokens=int(data.get("estimated_wasted_tokens", 0)),
            turn_index=turn_index,
        )


@dataclass(frozen=True)
class TurnReport:
    turn_index: int
    timestamp: str
    elapsed_since_prev_seconds: Optional[int]
    ttl_expired: bool
    prev_total_tokens: int
    curr_total_tokens: int
    prev_cacheable_tokens: int
    matched_prefix_tokens: int
    survived_cached_tokens: int
    busted_tokens: int
    potential_hit_rate: float
    expected_hit_rate: float
    actual_hit_rate: Optional[float]
    divergence: Optional[Divergence]
    estimated_input_usd: float
    wasted_usd: float
    saved_usd: float
    usage: Optional[CacheUsage]
    findings: list[Finding]
    source_file: Optional[str] = None
    source_line: Optional[int] = None

    @property
    def hit_rate(self) -> float:
        return self.actual_hit_rate if self.actual_hit_rate is not None else self.expected_hit_rate

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TurnReport:
        turn_index = int(data.get("turn_index", 0))
        cost = data.get("cost") or {}
        div_raw = data.get("divergence")
        usage_raw = data.get("usage")
        findings_raw = data.get("findings") or []
        return cls(
            turn_index=turn_index,
            timestamp=str(data.get("timestamp", "")),
            elapsed_since_prev_seconds=(
                int(data["elapsed_since_prev_seconds"])
                if data.get("elapsed_since_prev_seconds") is not None
                else None
            ),
            ttl_expired=bool(data.get("ttl_expired", False)),
            prev_total_tokens=int(data.get("prev_total_tokens", 0)),
            curr_total_tokens=int(data.get("curr_total_tokens", 0)),
            prev_cacheable_tokens=int(data.get("prev_cacheable_tokens", 0)),
            matched_prefix_tokens=int(data.get("matched_prefix_tokens", 0)),
            survived_cached_tokens=int(data.get("survived_cached_tokens", 0)),
            busted_tokens=int(data.get("busted_tokens", 0)),
            potential_hit_rate=float(data.get("potential_hit_rate", 0.0)),
            expected_hit_rate=float(data.get("expected_hit_rate", 0.0)),
            actual_hit_rate=(
                float(data["actual_hit_rate"]) if data.get("actual_hit_rate") is not None else None
            ),
            divergence=Divergence.from_dict(div_raw) if isinstance(div_raw, dict) else None,
            estimated_input_usd=float(cost.get("estimated_input_usd", 0.0)),
            wasted_usd=float(cost.get("wasted_usd", 0.0)),
            saved_usd=float(cost.get("saved_usd", 0.0)),
            usage=CacheUsage.from_dict(usage_raw) if isinstance(usage_raw, dict) else None,
            findings=[
                Finding.from_dict(item, turn_index=turn_index)
                for item in findings_raw
                if isinstance(item, dict)
            ],
            source_file=data.get("source_file"),
            source_line=data.get("source_line"),
        )


def _normalize_codes(codes: Optional[Iterable[str]]) -> Optional[set[str]]:
    if codes is None:
        return None
    if isinstance(codes, str):
        parts = [c.strip().upper() for c in codes.split(",") if c.strip()]
        return set(parts)
    return {str(c).strip().upper() for c in codes if str(c).strip()}


@dataclass
class AuditResult:
    session_id: str
    provider: str
    model: str
    total_turns: int
    total_input_tokens: int
    total_survived_cached_tokens: int
    total_busted_tokens: int
    expected_hit_rate: float
    actual_hit_rate: Optional[float]
    estimated_input_usd: float
    wasted_usd: float
    saved_usd: float
    turns: list[TurnReport] = field(default_factory=list)
    findings_by_code: dict[str, int] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict, repr=False)
    _source_paths: list[str] = field(default_factory=list, repr=False)
    _provider_override: str = field(default="auto", repr=False)
    _kv_block_size: int = field(default=16, repr=False)

    @property
    def hit_rate(self) -> float:
        """Effective repeat-turn KV-cache hit rate (actual if reported, else simulated expected)."""
        return self.actual_hit_rate if self.actual_hit_rate is not None else self.expected_hit_rate

    def findings(self, codes: Optional[Iterable[str]] = None) -> list[Finding]:
        """Returns all cache findings across turns, optionally filtered by rule codes."""
        wanted = _normalize_codes(codes)
        out: list[Finding] = []
        for turn in self.turns:
            for finding in turn.findings:
                if wanted is None or finding.rule_code.upper() in wanted:
                    out.append(finding)
        return out

    def explain_failures(
        self,
        *,
        min_hit_rate: Optional[float] = None,
        fail_on: Optional[Iterable[str]] = None,
        max_wasted_usd: Optional[float] = None,
    ) -> str:
        """Formats a concise human-readable explanation of cache misses, rule findings, and fixes."""
        lines = [
            (
                f"prefixscope session={self.session_id} provider={self.provider} "
                f"model={self.model} turns={self.total_turns}"
            ),
            (
                f"  hit_rate={self.hit_rate:.1%} "
                f"(expected={self.expected_hit_rate:.1%}, "
                f"actual={'n/a' if self.actual_hit_rate is None else f'{self.actual_hit_rate:.1%}'}) "
                f"wasted_usd=${self.wasted_usd:.4f} saved_usd=${self.saved_usd:.4f}"
            ),
        ]

        breaches: list[str] = []
        if min_hit_rate is not None and self.hit_rate + 1e-9 < min_hit_rate:
            breaches.append(
                f"hit rate {self.hit_rate:.1%} is below threshold {min_hit_rate:.1%}"
            )
        if max_wasted_usd is not None and self.wasted_usd > max_wasted_usd + 1e-12:
            breaches.append(
                f"wasted USD ${self.wasted_usd:.4f} exceeds limit ${max_wasted_usd:.4f}"
            )
        wanted_fail = _normalize_codes(fail_on)
        if wanted_fail:
            for code in sorted(wanted_fail):
                count = self.findings_by_code.get(code, 0)
                if count > 0:
                    breaches.append(f"forbidden rule {code} triggered {count} time(s)")

        if breaches:
            lines.append("  Threshold failures:")
            for reason in breaches:
                lines.append(f"    - {reason}")

        all_findings = self.findings()
        if all_findings:
            lines.append("  Root-cause findings:")
            for f in all_findings:
                lines.append(
                    f"    - [turn {f.turn_index}] {f.rule_code} ({f.rule_name}) at {f.json_path}: "
                    f"{f.explanation}"
                )
                lines.append(f"      Fix: {f.remediation}")
        elif not breaches:
            lines.append("  No KV-cache regressions detected.")

        return "\n".join(lines)

    def save_report(self, path: str | Path) -> Path:
        """Writes a standalone zero-CDN HTML Prefix Stability Flamegraph to `path`."""
        from ._backend import render_report_html, render_session_html

        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if self._source_paths:
            html = render_report_html(
                self._source_paths,
                provider=self._provider_override,
                kv_block_size=self._kv_block_size,
            )
        else:
            html = render_session_html(self.raw)
        target.write_text(html, encoding="utf-8")
        return target

    @classmethod
    def empty(cls, provider: str = "auto") -> AuditResult:
        return cls(
            session_id="empty",
            provider=provider,
            model="unknown",
            total_turns=0,
            total_input_tokens=0,
            total_survived_cached_tokens=0,
            total_busted_tokens=0,
            expected_hit_rate=0.0,
            actual_hit_rate=None,
            estimated_input_usd=0.0,
            wasted_usd=0.0,
            saved_usd=0.0,
            turns=[],
            findings_by_code={},
            raw={},
        )

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        source_paths: Optional[list[str]] = None,
        provider_override: str = "auto",
        kv_block_size: int = 16,
    ) -> AuditResult:
        turns_raw = data.get("turns") or []
        findings_map = {
            str(k): int(v) for k, v in (data.get("findings_by_code") or {}).items()
        }
        return cls(
            session_id=str(data.get("session_id", "unknown")),
            provider=str(data.get("provider", "unknown")),
            model=str(data.get("model", "unknown")),
            total_turns=int(data.get("total_turns", len(turns_raw))),
            total_input_tokens=int(data.get("total_input_tokens", 0)),
            total_survived_cached_tokens=int(data.get("total_survived_cached_tokens", 0)),
            total_busted_tokens=int(data.get("total_busted_tokens", 0)),
            expected_hit_rate=float(data.get("overall_expected_hit_rate", 0.0)),
            actual_hit_rate=(
                float(data["overall_actual_hit_rate"])
                if data.get("overall_actual_hit_rate") is not None
                else None
            ),
            estimated_input_usd=float(data.get("total_estimated_input_usd", 0.0)),
            wasted_usd=float(data.get("total_wasted_usd", 0.0)),
            saved_usd=float(data.get("total_saved_usd", 0.0)),
            turns=[TurnReport.from_dict(t) for t in turns_raw if isinstance(t, dict)],
            findings_by_code=findings_map,
            raw=dict(data),
            _source_paths=list(source_paths or []),
            _provider_override=provider_override,
            _kv_block_size=kv_block_size,
        )


@dataclass
class GateResult:
    passed: bool
    reasons: list[str]
    min_hit_rate: float
    max_wasted_usd: Optional[float]
    fail_on: list[str]
    audit: AuditResult

    @property
    def hit_rate(self) -> float:
        return self.audit.hit_rate

    @property
    def expected_hit_rate(self) -> float:
        return self.audit.expected_hit_rate

    @property
    def actual_hit_rate(self) -> Optional[float]:
        return self.audit.actual_hit_rate

    @property
    def wasted_usd(self) -> float:
        return self.audit.wasted_usd

    @property
    def saved_usd(self) -> float:
        return self.audit.saved_usd

    @property
    def total_turns(self) -> int:
        return self.audit.total_turns

    @property
    def turns(self) -> list[TurnReport]:
        return self.audit.turns

    @property
    def findings_by_code(self) -> dict[str, int]:
        return self.audit.findings_by_code

    def findings(self, codes: Optional[Iterable[str]] = None) -> list[Finding]:
        return self.audit.findings(codes=codes)

    def explain_failures(self) -> str:
        header = "GATE PASSED" if self.passed else "GATE FAILED"
        details = self.audit.explain_failures(
            min_hit_rate=self.min_hit_rate,
            fail_on=self.fail_on,
            max_wasted_usd=self.max_wasted_usd,
        )
        if not self.reasons:
            return f"{header}\n{details}"
        reason_lines = "\n".join(f"  * {r}" for r in self.reasons)
        return f"{header}\nReasons:\n{reason_lines}\n{details}"

    def save_report(self, path: str | Path) -> Path:
        return self.audit.save_report(path)

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        min_hit_rate: float,
        max_wasted_usd: Optional[float],
        fail_on: list[str],
        source_paths: list[str],
        provider_override: str = "auto",
        kv_block_size: int = 16,
    ) -> GateResult:
        audit = AuditResult.from_dict(
            data,
            source_paths=source_paths,
            provider_override=provider_override,
            kv_block_size=kv_block_size,
        )
        return cls(
            passed=bool(data.get("gate_passed", False)),
            reasons=[str(r) for r in (data.get("gate_reasons") or [])],
            min_hit_rate=float(data.get("min_hit_rate", min_hit_rate)),
            max_wasted_usd=(
                float(data["max_wasted_usd"])
                if data.get("max_wasted_usd") is not None
                else max_wasted_usd
            ),
            fail_on=list(fail_on),
            audit=audit,
        )
