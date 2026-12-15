"""G23b-T-004: 정상 10건 일치 검증 단위 테스트 (매칭 모듈: verify_loss.id_matcher)."""

from __future__ import annotations

from collector_agent.verify_loss.id_matcher import evaluate_loss, match_origin_ids
from collector_agent.verify_loss.models import VerificationStatus
from helpers import make_ids


def test_g23b_t004_normal_10_events() -> None:
    """정상 10건: 원본·raw·ES가 모두 일치하면 통과하고 중복·미확인 0이다."""
    origin = make_ids("evt", 10)

    matched = match_origin_ids(origin, origin)
    assert len(matched.verified_set) == 10
    assert matched.unverified_ids == []

    result = evaluate_loss(
        origin_ids=origin,
        raw_ids=origin,
        es_ids=origin,
        dlq_pre_ids=[],
        dlq_post_ids=[],
    )

    assert result.passed is True
    assert result.status is VerificationStatus.PASS
    assert result.origin_count == 10
    assert result.raw_record_count == 10
    assert result.raw_unique_count == 10
    assert result.duplicate_count == 0
    assert result.final_unique_count == 10
    assert result.verified_count == 10
    assert result.unverified_count == 0
    assert result.unverified_ids == []
    assert result.failure_reason is None
