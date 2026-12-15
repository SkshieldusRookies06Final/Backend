"""G23b-T-004: 저장소별 조회 실패(QUERY_ERROR) 단위 테스트 (매칭 모듈: store_fetcher, poller)."""

from __future__ import annotations

import pytest

from collector_agent.verify_loss.models import StorageQueryError, VerificationStatus
from collector_agent.verify_loss.poller import verify_no_loss
from collector_agent.verify_loss.store_fetcher import fetch_all_stores
from helpers import FakeClock, FakeStorageBackend, make_ids


@pytest.mark.parametrize("failing_store", ["raw", "elasticsearch", "dlq_pre", "dlq_post"])
def test_g23b_t004_query_failure_is_not_success(failing_store: str) -> None:
    """조회 실패: 어느 저장소든 조회 예외가 발생하면 성공으로 처리하지 않고 QUERY_ERROR를 반환한다."""
    origin = make_ids("evt", 10)
    clock = FakeClock()
    backend = FakeStorageBackend(
        [{"raw": origin, "es": origin, "dlq_pre": [], "dlq_post": []}],
        error_on={failing_store: ConnectionError("connection refused")},
    )

    with pytest.raises(StorageQueryError, match=failing_store):
        fetch_all_stores(
            backend,
            start_at="2026-12-14T00:00:00Z",
            end_at="2026-12-14T00:05:00Z",
        )

    result = verify_no_loss(
        origin,
        backend,
        start_at="2026-12-14T00:00:00Z",
        end_at="2026-12-14T00:05:00Z",
        timeout_seconds=5.0,
        poll_interval_seconds=1.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
    )

    assert result.passed is False
    assert result.status is VerificationStatus.QUERY_ERROR
    assert result.unverified_count == 10
    assert result.failure_reason is not None
    assert failing_store in result.failure_reason
