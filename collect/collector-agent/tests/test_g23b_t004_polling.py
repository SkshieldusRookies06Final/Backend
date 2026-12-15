"""G23b-T-004: 지연 적재 폴링 성공 단위 테스트 (매칭 모듈: verify_loss.poller, verify_loss.runner)."""

from __future__ import annotations

from collector_agent.verify_loss.models import VerificationStatus
from collector_agent.verify_loss.runner import run_from_backend
from helpers import FakeClock, FakeStorageBackend, make_ids


def test_g23b_t004_polling_succeeds_before_timeout() -> None:
    """지연 적재: 첫 조회에서 일부 미도착이어도 제한 시간 내 다음 조회에서 확인되면 통과한다."""
    origin = make_ids("evt", 10)
    clock = FakeClock()
    backend = FakeStorageBackend(
        [
            {"raw": origin, "es": origin[:7], "dlq_pre": [], "dlq_post": []},
            {"raw": origin, "es": origin[:9], "dlq_pre": [origin[9]], "dlq_post": []},
        ]
    )

    result = run_from_backend(
        origin,
        backend,
        start_at="2026-12-14T00:00:00Z",
        end_at="2026-12-14T00:05:00Z",
        timeout_seconds=5.0,
        poll_interval_seconds=1.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
    )

    assert result.passed is True
    assert result.status is VerificationStatus.PASS
    assert result.attempts == 2
    assert result.elapsed_seconds == 1.0
    assert result.unverified_count == 0
