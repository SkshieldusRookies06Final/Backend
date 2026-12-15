"""G23b-T-004: 저장소 간 중복 1회 집계 검증 단위 테스트 (매칭 모듈: verify_loss.store_merger)."""

from __future__ import annotations

from collector_agent.verify_loss.id_matcher import evaluate_loss
from collector_agent.verify_loss.store_merger import merge_final_stores
from helpers import make_ids


def test_g23b_t004_cross_store_duplicates_counted_once() -> None:
    """저장소 간 중복: 같은 event_id가 ES와 DLQ에 중복 존재해도 한 번으로 센다."""
    origin = make_ids("evt", 10)

    merged = merge_final_stores(
        es_ids=origin[:8],
        dlq_pre_ids=origin[6:9],   # evt-007, evt-008은 ES와 중복
        dlq_post_ids=origin[8:10], # evt-009는 D1과 중복
    )
    assert len(merged) == 10
    assert merged == set(origin)

    result = evaluate_loss(
        origin_ids=origin,
        raw_ids=origin,
        es_ids=origin[:8],
        dlq_pre_ids=origin[6:9],
        dlq_post_ids=origin[8:10],
    )

    assert result.passed is True
    assert result.final_unique_count == 10
    assert result.verified_count == 10
    assert result.unverified_count == 0
