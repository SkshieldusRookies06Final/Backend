"""G23b-T-004: ES 8건 / DLQ 2건 분산 검증 단위 테스트 (매칭 모듈: verify_loss.store_merger)."""

from __future__ import annotations

from collector_agent.verify_loss.id_matcher import evaluate_loss
from collector_agent.verify_loss.models import VerificationStatus
from collector_agent.verify_loss.store_merger import merge_final_stores
from helpers import make_ids


def test_g23b_t004_split_es_8_and_dlq_2() -> None:
    """ES 8건 / DLQ 2건 분산: O - (E ∪ D1 ∪ D2)가 공집합이면 통과한다."""
    origin = make_ids("evt", 10)

    merged = merge_final_stores(
        es_ids=origin[:8],
        dlq_pre_ids=[origin[8]],
        dlq_post_ids=[origin[9]],
    )
    assert merged == set(origin)

    result = evaluate_loss(
        origin_ids=origin,
        raw_ids=origin,
        es_ids=origin[:8],
        dlq_pre_ids=[origin[8]],
        dlq_post_ids=[origin[9]],
    )

    assert result.passed is True
    assert result.status is VerificationStatus.PASS
    assert result.final_unique_count == 10
    assert result.verified_count == 10
    assert result.unverified_count == 0
