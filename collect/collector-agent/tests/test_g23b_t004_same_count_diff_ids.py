"""G23b-T-004: 같은 건수의 다른 ID 실패 검증 단위 테스트 (매칭 모듈: verify_loss.id_matcher)."""

from __future__ import annotations

from collector_agent.verify_loss.id_matcher import evaluate_loss, match_origin_ids
from collector_agent.verify_loss.models import VerificationStatus
from helpers import make_ids


def test_g23b_t004_same_count_different_ids_fails() -> None:
    """같은 건수의 다른 ID: 건수가 10건으로 같더라도 ID가 다르면 실패해야 한다."""
    origin = make_ids("origin", 10)
    other_ids = make_ids("other", 10)

    matched = match_origin_ids(origin, other_ids)
    assert len(matched.verified_set) == 0
    assert matched.unverified_ids == origin

    result = evaluate_loss(
        origin_ids=origin,
        raw_ids=other_ids,
        es_ids=other_ids,
        dlq_pre_ids=[],
        dlq_post_ids=[],
    )

    assert result.passed is False
    assert result.status is VerificationStatus.TIMEOUT
    assert result.origin_count == 10
    assert result.final_unique_count == 10
    assert result.verified_count == 0
    assert result.unverified_count == 10
    assert result.unverified_ids == origin
