"""G-18: GoTestWAF 0.5.11 실행 사전검사 · 요청 속도/간격 제어 · 검증데이터 기록 모듈.

담당 태스크:
- G18-T-001: 지정 ALB·필수 용도 인자 검사, 평가용 실행 전 WAF 차단 목록 비어 있음 확인
- G18-T-002: 초당 최대 2건 요청 속도 및 이전 종료~다음 시작 120초 초과 간격 강제
- G18-T-004: 실행 시작·종료, 기법, 용도, 기대 규칙, 출발지 IP를 G-14 API로 기록
- G18-T-005: 허가된 대상에서 필수 사례별 3회 시험 및 결과 대조
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

MAX_REQUESTS_PER_SECOND = 2
MIN_RUN_INTERVAL_SECONDS = 120
DEFAULT_SEND_DELAY_MS = 550
DEFAULT_RANDOM_DELAY_MS = 100
DEFAULT_WORKERS = 1
ALLOWED_PURPOSES = frozenset({"dev", "eval", "demo"})


class PreconditionError(ValueError):
    """GoTestWAF 실행 사전검사 불충족 예외."""


@dataclass
class RunConfig:
    """GoTestWAF 1회 실행 설정."""

    target_url: str
    purpose: str
    technique: str
    expected_rules: list[str]


@dataclass
class RateLimitConfig:
    """GoTestWAF 요청 속도 제어 옵션."""

    send_delay_ms: int = DEFAULT_SEND_DELAY_MS
    random_delay_ms: int = DEFAULT_RANDOM_DELAY_MS
    workers: int = DEFAULT_WORKERS


def _normalize_target_url(url: str) -> str:
    """대상 URL 비교를 위해 공백과 끝 슬래시를 정리하고 스킴·호스트를 소문자화한다."""
    cleaned = url.strip()
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.netloc:
        return cleaned.rstrip("/")
    normalized_path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{normalized_path}"


def validate_preconditions(config: RunConfig, allowed_target: str, blocklist_empty: bool) -> None:
    """G18-T-001: 지정 ALB, 필수 용도 인자, 평가용 차단 목록 공백 여부를 검사한다."""
    normalized_target = _normalize_target_url(config.target_url or "")
    normalized_allowed = _normalize_target_url(allowed_target or "")
    if not normalized_allowed:
        raise PreconditionError("허용된 대상 ALB 주소(allowed_target)가 설정되지 않았습니다.")
    if not normalized_target or normalized_target != normalized_allowed:
        raise PreconditionError(
            f"허가되지 않은 대상 URL입니다: {config.target_url!r} (허용 대상: {allowed_target!r})"
        )

    purpose = (config.purpose or "").strip()
    if not purpose:
        raise PreconditionError("필수 용도 인자(purpose)가 누락되었습니다.")
    if purpose not in ALLOWED_PURPOSES:
        allowed = ", ".join(sorted(ALLOWED_PURPOSES))
        raise PreconditionError(f"허용되지 않은 용도(purpose)입니다: {purpose!r} (허용: {allowed})")

    # 평가용(eval) 실행은 AWS WAF 차단 목록이 비어 있어야만 탐지 성능 평가 오염을 막을 수 있다.
    if purpose == "eval" and not blocklist_empty:
        raise PreconditionError("평가용(eval) 실행 전 WAF 차단 목록이 비어 있어야 합니다.")


def validate_rate_limit(
    rate: RateLimitConfig,
    max_rps: int = MAX_REQUESTS_PER_SECOND,
) -> None:
    """G18-T-002: 최악 지연(randomDelay=0) 기준으로도 초당 최대 요청 수를 넘지 않는지 검증한다."""
    if rate.workers < 1:
        raise PreconditionError(f"workers는 1 이상이어야 합니다: {rate.workers}")
    if rate.send_delay_ms <= 0:
        raise PreconditionError(f"send_delay_ms는 0보다 커야 합니다: {rate.send_delay_ms}")
    if rate.random_delay_ms < 0:
        raise PreconditionError(f"random_delay_ms는 0 이상이어야 합니다: {rate.random_delay_ms}")

    # randomDelay가 0으로 뽑혀도 RPS 상한을 넘지 않도록 send_delay_ms만으로 상한을 계산한다.
    effective_rps = (rate.workers * 1000) / rate.send_delay_ms
    if effective_rps > max_rps:
        raise PreconditionError(
            f"요청 속도 상한(초당 {max_rps}건)을 초과합니다: "
            f"workers={rate.workers}, send_delay_ms={rate.send_delay_ms} (예상 {effective_rps:.2f} rps)"
        )


def _to_utc(dt: datetime) -> datetime:
    """naive datetime을 UTC aware datetime으로 정규화한다."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def ensure_run_interval(
    last_finished_at: datetime | None,
    now: datetime | None = None,
    min_interval_seconds: int = MIN_RUN_INTERVAL_SECONDS,
) -> None:
    """G18-T-002: 이전 시험 종료부터 다음 시작까지 120초 초과 간격을 강제한다."""
    if last_finished_at is None:
        return
    current = _to_utc(now) if now is not None else datetime.now(timezone.utc)
    elapsed = (current - _to_utc(last_finished_at)).total_seconds()
    if elapsed <= min_interval_seconds:
        raise PreconditionError(
            f"이전 시험 종료 후 {min_interval_seconds}초 초과 대기해야 합니다: 경과 {elapsed:.1f}초"
        )


def build_gotestwaf_args(
    config: RunConfig,
    rate: RateLimitConfig | None = None,
    *,
    skip_waf_block_check: bool = False,
) -> list[str]:
    """G18-T-002: 속도 상한을 검증한 뒤 GoTestWAF 0.5.11 CLI 인자 목록을 조립한다."""
    effective_rate = rate or RateLimitConfig()
    validate_rate_limit(effective_rate)

    args = [
        "--url",
        config.target_url.strip(),
        "--sendDelay",
        str(effective_rate.send_delay_ms),
        "--randomDelay",
        str(effective_rate.random_delay_ms),
        "--workers",
        str(effective_rate.workers),
    ]
    if config.technique.strip():
        args.extend(["--testSet", config.technique.strip()])
    if skip_waf_block_check:
        args.append("--skipWAFBlockCheck")
    return args
