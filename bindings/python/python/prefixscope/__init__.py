"""prefixscope: Wireshark, flamegraph, and CI regression gate for LLM prompt KV-cache."""

from ._backend import backend_mode, valid_providers, valid_rule_codes
from .capture import CaptureHandle, audit, capture, gate, render_report, stabilize
from .types import AuditResult, CacheUsage, Divergence, Finding, GateResult, TurnReport

__version__ = "0.1.0"

__all__ = [
    "AuditResult",
    "CacheUsage",
    "CaptureHandle",
    "Divergence",
    "Finding",
    "GateResult",
    "TurnReport",
    "__version__",
    "audit",
    "backend_mode",
    "capture",
    "gate",
    "render_report",
    "stabilize",
    "valid_providers",
    "valid_rule_codes",
]
