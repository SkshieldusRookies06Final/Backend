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
import math
import subprocess
from typing import Callable
from urllib.parse import urlsplit

MAX_REQUESTS_PER_SECOND = 2
MIN_RUN_INTERVAL_SECONDS = 120
# 시작할 때 지연 없이 나가는 확인 요청 2건과 첫 공격 요청이 같은 1초에 들지 않게 1000ms로 둔다.
DEFAULT_SEND_DELAY_MS = 1000
DEFAULT_RANDOM_DELAY_MS = 100
DEFAULT_WORKERS = 1
ALLOWED_PURPOSES = frozenset({"dev", "eval", "demo"})
GOTESTWAF_DOCKER_IMAGE = "wallarm/gotestwaf:0.5.11"
ALLOWED_EXECUTION_MODES = frozenset({"docker", "binary"})


class PreconditionError(ValueError):
    """GoTestWAF 실행 사전검사 불충족 예외."""


class ExecutionError(RuntimeError):
    """GoTestWAF 프로세스 실행 실패 예외."""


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


@dataclass(frozen=True)
class ExecutionResult:
    """GoTestWAF 1회 실행 결과."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    started_at: datetime
    ended_at: datetime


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

    # randomDelay=0 및 GoTestWAF 시작 시 지연 없이 나가는 요청과 1초 창 경계를 포함해 최악 건수를 계산한다.
    # 예: workers=1, send_delay_ms=550 -> 1 * (ceil(1000/550) + 1) = 3 > 2 (거부)
    #     workers=1, send_delay_ms=1000 -> 1 * (ceil(1000/1000) + 1) = 2 <= 2 (허용)
    worst_case_rps = rate.workers * (math.ceil(1000 / rate.send_delay_ms) + 1)
    if worst_case_rps > max_rps:
        raise PreconditionError(
            f"요청 속도 상한(초당 {max_rps}건)을 초과할 수 있습니다: "
            f"workers={rate.workers}, send_delay_ms={rate.send_delay_ms} (최악 1초 창 {worst_case_rps}건)"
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
    report_format: str | None = None,
    no_email_report: bool = False,
    test_case: str | None = None,
    test_set: str | None = None,
    skip_prechecks: bool = False,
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
    selected_set = (test_set or config.technique).strip()
    if selected_set:
        args.extend(["--testSet", selected_set])
    if test_case and test_case.strip():
        args.extend(["--testCase", test_case.strip()])
    if skip_waf_block_check:
        args.append("--skipWAFBlockCheck")
    if skip_prechecks:
        # 이 확인 요청들은 sendDelay를 지키지 않고 한꺼번에 나가므로 초당 상한을 넘긴다.
        args.extend(["--skipWAFIdentification", "--skipGraphQLCheck", "--skipGRPCCheck"])
    if report_format and report_format.strip():
        args.extend(["--reportFormat", report_format.strip()])
    if no_email_report:
        args.append("--noEmailReport")
    return args


def build_execution_command(
    config: RunConfig,
    rate: RateLimitConfig | None = None,
    *,
    execution_mode: str = "docker",
    docker_image: str = GOTESTWAF_DOCKER_IMAGE,
    binary_path: str = "gotestwaf",
    skip_waf_block_check: bool = False,
    report_format: str | None = "none",
    no_email_report: bool = True,
    test_case: str | None = None,
    test_set: str | None = None,
    skip_prechecks: bool = False,
) -> list[str]:
    """G18-T-005: GoTestWAF 0.5.11을 Docker(기본) 또는 바이너리로 실행할 명령을 조립한다."""
    mode = (execution_mode or "").strip().lower()
    if mode not in ALLOWED_EXECUTION_MODES:
        allowed = ", ".join(sorted(ALLOWED_EXECUTION_MODES))
        raise PreconditionError(f"허용되지 않은 실행 모드입니다: {execution_mode!r} (허용: {allowed})")

    args = build_gotestwaf_args(
        config,
        rate,
        skip_waf_block_check=skip_waf_block_check,
        report_format=report_format,
        no_email_report=no_email_report,
        test_case=test_case,
        test_set=test_set,
        skip_prechecks=skip_prechecks,
    )
    if mode == "docker":
        image = (docker_image or "").strip()
        if not image:
            raise PreconditionError("Docker 이미지 이름이 비어 있습니다.")
        return ["docker", "run", "--rm", image, *args]

    binary = (binary_path or "").strip()
    if not binary:
        raise PreconditionError("GoTestWAF 바이너리 경로가 비어 있습니다.")
    return [binary, *args]


CommandRunner = Callable[[list[str]], tuple[int, str, str]]


def _default_command_runner(command: list[str]) -> tuple[int, str, str]:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    return completed.returncode, completed.stdout, completed.stderr


def execute_gotestwaf(
    config: RunConfig,
    allowed_target: str,
    blocklist_empty: bool,
    *,
    rate: RateLimitConfig | None = None,
    last_finished_at: datetime | None = None,
    now_fn: Callable[[], datetime] | None = None,
    min_interval_seconds: int = MIN_RUN_INTERVAL_SECONDS,
    execution_mode: str = "docker",
    docker_image: str = GOTESTWAF_DOCKER_IMAGE,
    binary_path: str = "gotestwaf",
    skip_waf_block_check: bool = False,
    report_format: str | None = "none",
    no_email_report: bool = True,
    test_case: str | None = None,
    test_set: str | None = None,
    skip_prechecks: bool = False,
    command_runner: CommandRunner | None = None,
    raise_on_error: bool = True,
) -> ExecutionResult:
    """사전검사·속도·간격 검증을 통과한 뒤 GoTestWAF 1회 실행을 수행하고 시작·종료 시각을 기록한다."""
    clock = now_fn or (lambda: datetime.now(timezone.utc))
    validate_preconditions(config, allowed_target=allowed_target, blocklist_empty=blocklist_empty)
    started_at = _to_utc(clock())
    ensure_run_interval(last_finished_at, now=started_at, min_interval_seconds=min_interval_seconds)

    command = build_execution_command(
        config,
        rate,
        execution_mode=execution_mode,
        docker_image=docker_image,
        binary_path=binary_path,
        skip_waf_block_check=skip_waf_block_check,
        report_format=report_format,
        no_email_report=no_email_report,
        test_case=test_case,
        test_set=test_set,
        skip_prechecks=skip_prechecks,
    )

    runner_fn = command_runner or _default_command_runner
    returncode, stdout, stderr = runner_fn(command)
    ended_at = _to_utc(clock())
    if ended_at < started_at:
        ended_at = started_at

    result = ExecutionResult(
        command=command,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        started_at=started_at,
        ended_at=ended_at,
    )
    if raise_on_error and returncode != 0:
        raise ExecutionError(f"GoTestWAF 실행 실패(exit={returncode}): {stderr.strip() or stdout.strip()}")
    return result
