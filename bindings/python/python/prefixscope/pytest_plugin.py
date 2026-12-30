from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Iterator, Optional

import pytest

from .capture import CaptureHandle, capture


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("prefixscope", "LLM KV-cache regression testing")
    group.addoption(
        "--prefixscope-min-hit-rate",
        action="store",
        type=float,
        default=None,
        dest="prefixscope_min_hit_rate",
        help="Default minimum KV-cache hit rate applied by prefixscope_capture fixture (0.0..1.0).",
    )
    group.addoption(
        "--prefixscope-report-dir",
        action="store",
        type=str,
        default=None,
        dest="prefixscope_report_dir",
        help="Directory where prefixscope_capture automatically writes HTML flamegraph reports.",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "prefixscope(min_hit_rate=..., fail_on=...): configure KV-cache regression expectations for a test",
    )


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")
    return cleaned or "test"


@pytest.fixture
def prefixscope_capture(request: pytest.FixtureRequest) -> Iterator[Callable[..., CaptureHandle]]:
    """Pytest fixture factory creating managed `prefixscope.capture(...)` proxy contexts.

    Usage:
        def test_agent_cache(prefixscope_capture):
            with prefixscope_capture(provider="anthropic", upstream=mock_url, min_hit_rate=0.85) as cap:
                run_agent(base_url=cap.url)
            assert cap.hit_rate >= 0.85, cap.explain_failures()
    """
    default_min_hit_rate: Optional[float] = request.config.getoption("prefixscope_min_hit_rate")
    report_dir_opt: Optional[str] = request.config.getoption("prefixscope_report_dir")

    marker = request.node.get_closest_marker("prefixscope")
    marker_kwargs = dict(marker.kwargs) if marker is not None else {}

    created: list[CaptureHandle] = []

    def _factory(**kwargs: object) -> CaptureHandle:
        merged = dict(marker_kwargs)
        merged.update(kwargs)
        if merged.get("min_hit_rate") is None and default_min_hit_rate is not None:
            merged["min_hit_rate"] = default_min_hit_rate
        handle = capture(**merged)  # type: ignore[arg-type]
        created.append(handle)
        return handle

    yield _factory

    teardown_errors: list[Exception] = []
    for idx, handle in enumerate(created):
        try:
            handle.stop()
        except Exception as exc:  # noqa: BLE001
            teardown_errors.append(exc)
        if report_dir_opt:
            try:
                if handle.total_turns > 0:
                    out_dir = Path(report_dir_opt)
                    suffix = f"_{idx}" if len(created) > 1 else ""
                    out_file = out_dir / f"{_safe_filename(request.node.name)}{suffix}.html"
                    handle.save_report(out_file)
            except Exception as exc:  # noqa: BLE001
                teardown_errors.append(exc)

    if teardown_errors:
        raise teardown_errors[0]
