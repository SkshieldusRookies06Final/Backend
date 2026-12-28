"""G18-T-002: GoTestWAF 요청 속도 제어 및 실행 간격 강제 단위 테스트."""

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
    validate_rate_limit,
)


def _make_config() -> RunConfig:
    return RunConfig(
        target_url="https://alb.example.internal",
        purpose="eval",
        technique="sqli",
        expected_rules=["R-006"],
    )


@pytest.mark.parametrize(
    ("workers", "send_delay_ms", "random_delay_ms"),
    [
        (1, 1000, 0),
        (1, 1000, 100),
        (1, 1500, 200),
    ],
)
def test_validate_rate_limit_allows_within_max_rps(
    workers: int,
    send_delay_ms: int,
    random_delay_ms: int,
) -> None:
    """초당 최대 2건 이하(시작 버스트·1초 창 경계 포함) 속도 설정은 통과한다."""
    validate_rate_limit(
        RateLimitConfig(
            send_delay_ms=send_delay_ms,
            random_delay_ms=random_delay_ms,
            workers=workers,
        )
    )


@pytest.mark.parametrize(
    ("workers", "send_delay_ms", "random_delay_ms"),
    [
        (1, 499, 200),
        (1, 500, 0),
        (1, 550, 100),
        (1, 999, 100),
        (2, 500, 100),
        (2, 1000, 50),
        (5, 400, 400),
        (0, 1000, 0),
        (1, 0, 0),
        (1, 1000, -1),
    ],
)
def test_validate_rate_limit_refuses_exceeding_rps_or_invalid_values(
    workers: int,
    send_delay_ms: int,
    random_delay_ms: int,
) -> None:
    """초당 2건을 넘거나 잘못된 옵션 값은 거부한다."""
    with pytest.raises(PreconditionError):
        validate_rate_limit(
            RateLimitConfig(
                send_delay_ms=send_delay_ms,
                random_delay_ms=random_delay_ms,
                workers=workers,
            )
        )


def test_ensure_run_interval_allows_first_run_and_over_120s() -> None:
    """첫 실행(None)과 직전 종료 후 120초 초과 시에는 통과한다."""
    ensure_run_interval(None)
    finished = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    ensure_run_interval(finished, now=finished + timedelta(seconds=MIN_RUN_INTERVAL_SECONDS + 1))


@pytest.mark.parametrize("elapsed_seconds", [0, 60, 120])
def test_ensure_run_interval_refuses_120s_or_less(elapsed_seconds: int) -> None:
    """직전 종료 후 120초 이하 경과 시 재실행을 거부한다."""
    finished = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(PreconditionError):
        ensure_run_interval(finished, now=finished + timedelta(seconds=elapsed_seconds))


def test_build_gotestwaf_args_includes_rate_options_and_validates() -> None:
    """GoTestWAF CLI 인자에 속도 옵션과 대상·기법 옵션이 포함된다."""
    args = build_gotestwaf_args(
        _make_config(),
        RateLimitConfig(send_delay_ms=1000, random_delay_ms=150, workers=1),
        skip_waf_block_check=True,
    )
    assert args == [
        "--url",
        "https://alb.example.internal",
        "--sendDelay",
        "1000",
        "--randomDelay",
        "150",
        "--workers",
        "1",
        "--testSet",
        "sqli",
        "--skipWAFBlockCheck",
    ]
