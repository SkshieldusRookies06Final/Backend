"""G18-T-002 인수조건: 요청 속도 및 실행 간격 강제 확인."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from gotestwaf.runner import (
    MIN_RUN_INTERVAL_SECONDS,
    PreconditionError,
    RateLimitConfig,
    RunConfig,
    build_gotestwaf_args,
    ensure_run_interval,
)


def test_gotestwaf_keeps_request_interval() -> None:
    """G18-T-002: 초당 최대 2건 및 실행 간격 120초 초과 강제 확인."""
    config = RunConfig(
        target_url="https://juice-alb.example.internal",
        purpose="eval",
        technique="sqli",
        expected_rules=["R-006"],
    )

    # 1) 초당 2건을 초과할 수 있는 속도 옵션(550ms 포함)은 CLI 조립 단계에서 거부된다.
    with pytest.raises(PreconditionError):
        build_gotestwaf_args(config, RateLimitConfig(send_delay_ms=400, random_delay_ms=400, workers=5))
    with pytest.raises(PreconditionError):
        build_gotestwaf_args(config, RateLimitConfig(send_delay_ms=550, random_delay_ms=100, workers=1))

    args = build_gotestwaf_args(config, RateLimitConfig(send_delay_ms=1000, random_delay_ms=100, workers=1))
    assert "--sendDelay" in args
    assert "1000" in args

    # 2) 직전 시험 종료 후 120초 이내는 거부되고, 120초 초과 후에는 허용된다.
    finished_at = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(PreconditionError):
        ensure_run_interval(finished_at, now=finished_at + timedelta(seconds=MIN_RUN_INTERVAL_SECONDS))

    ensure_run_interval(finished_at, now=finished_at + timedelta(seconds=MIN_RUN_INTERVAL_SECONDS + 1))
