"""G23b-T-004: raw 중복 10건 재전송 검증 단위 테스트 (매칭 모듈: verify_loss.duplicate_counter)."""

from __future__ import annotations

from collector_agent.verify_loss.duplicate_counter import count_raw_duplicates
from collector_agent.verify_loss.id_matcher import evaluate_loss
from collector_agent.verify_loss.models import VerificationStatus
from helpers import make_ids


def test_g23b_t004_duplicate_10_events() -> None:
    """중복 10건: raw에 10건이 2회씩 들어가도 ES 고유 10건이면 통과하고 중복 수 10을 기록한다."""
    origin = make_ids("evt", 10)
    raw_with_duplicates = origin + origin

    raw_stats = count_raw_duplicates(raw_with_duplicates)
    assert raw_stats.record_count == 20
    assert raw_stats.unique_count == 10
    assert raw_stats.duplicate_count == 10

    result = evaluate_loss(
        origin_ids=origin,
        raw_ids=raw_with_duplicates,
        es_ids=origin,
        dlq_pre_ids=[],
        dlq_post_ids=[],
    )

    assert result.passed is True
    assert result.status is VerificationStatus.PASS
    assert result.origin_count == 10
    assert result.raw_record_count == 20
    assert result.raw_unique_count == 10
    assert result.duplicate_count == 10
    assert result.final_unique_count == 10
    assert result.unverified_count == 0
