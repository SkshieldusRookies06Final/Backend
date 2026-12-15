"""G23b-T-004: 제한시간 반복 폴링 · 지연 적재 확인 · TIMEOUT/QUERY_ERROR 판정 모듈.

매칭 단위 테스트:
- tests/test_g23b_t004_missing_timeout.py
- tests/test_g23b_t004_polling.py
- tests/test_g23b_t004_query_failure.py
"""

from __future__ import annotations

import time
from typing import Callable, Iterable

from collector_agent.verify_loss.id_matcher import evaluate_loss
from collector_agent.verify_loss.models import (
    LossCheckResult,
    StorageQueryBackend,
    StorageQueryError,
    VerificationStatus,
    normalize_id_sequence,
)
from collector_agent.verify_loss.store_fetcher import fetch_all_stores


def verify_no_loss(
    origin_ids: Iterable[str],
    backend: StorageQueryBackend,
    *,
    start_at: str,
    end_at: str,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 1.0,
    retry_on_query_error: bool = False,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> LossCheckResult:
    """모든 원본 ID가 확인되거나 제한 시간에 도달할 때까지 저장소를 반복 조회한다."""
    origin_set = set(normalize_id_sequence(origin_ids, "origin_ids"))
    if not origin_set:
        raise ValueError("origin_ids는 1건 이상이어야 합니다.")
    if timeout_seconds < 0:
        raise ValueError("timeout_seconds는 0 이상이어야 합니다.")
    if poll_interval_seconds < 0:
        raise ValueError("poll_interval_seconds는 0 이상이어야 합니다.")

    started_at = clock()
    deadline = started_at + timeout_seconds
    attempts = 0
    last_result: LossCheckResult | None = None

    while True:
        attempts += 1
        try:
            snapshot = fetch_all_stores(backend, start_at, end_at)
        except StorageQueryError as exc:
            now = clock()
            elapsed = max(0.0, now - started_at)
            if not retry_on_query_error or now >= deadline:
                return LossCheckResult(
                    passed=False,
                    status=VerificationStatus.QUERY_ERROR,
                    origin_count=len(origin_set),
                    raw_record_count=0,
                    raw_unique_count=0,
                    duplicate_count=0,
                    final_unique_count=0,
                    verified_count=0,
                    unverified_count=len(origin_set),
                    unverified_ids=sorted(origin_set),
                    attempts=attempts,
                    elapsed_seconds=elapsed,
                    failure_reason=str(exc),
                )
            sleep_for = min(poll_interval_seconds, max(0.0, deadline - now))
            if sleep_for > 0:
                sleeper(sleep_for)
            continue

        now = clock()
        elapsed = max(0.0, now - started_at)
        timed_out = now >= deadline
        result = evaluate_loss(
            origin_set,
            snapshot.raw_ids,
            snapshot.es_ids,
            snapshot.dlq_pre_ids,
            snapshot.dlq_post_ids,
            attempts=attempts,
            elapsed_seconds=elapsed,
            timed_out=timed_out,
        )
        if result.passed:
            return result

        last_result = result
        if timed_out:
            return last_result

        sleep_for = min(poll_interval_seconds, max(0.0, deadline - now))
        if sleep_for > 0:
            sleeper(sleep_for)
