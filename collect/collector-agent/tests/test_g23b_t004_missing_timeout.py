"""G23b-T-004: 누락 ID 제한시간 초과 단위 테스트 (매칭 모듈: verify_loss.poller)."""

from __future__ import annotations

from collector_agent.verify_loss.models import VerificationStatus
from collector_agent.verify_loss.poller import verify_no_loss
from helpers import FakeClock, FakeStorageBackend, make_ids


def test_g23b_t004_missing_ids_timeout_not_confirmed_loss() -> None:
    """누락 ID: 제한 시간까지 미확인 ID가 남으면 TIMEOUT 실패로 처리하되 확정 유실로 단정하지 않는다."""
    origin = make_ids("evt", 10)
    arrived = origin[:8]
    clock = FakeClock()
    backend = FakeStorageBackend(
        [{"raw": origin, "es": arrived, "dlq_pre": [], "dlq_post": []}]
    )

    result = verify_no_loss(
        origin,
        backend,
        start_at="2026-12-14T00:00:00Z",
        end_at="2026-12-14T00:05:00Z",
        timeout_seconds=3.0,
        poll_interval_seconds=1.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
    )

    assert result.passed is False
    assert result.status is VerificationStatus.TIMEOUT
    assert result.unverified_count == 2
    assert result.unverified_ids == ["evt-009", "evt-010"]
    assert result.attempts == 4
    assert result.failure_reason is not None
    assert "확정 유실로 단정하지 않음" in result.failure_reason
