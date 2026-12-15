"""G23b-T-004: 최종 저장소(ES ∪ D1 ∪ D2) 병합 및 저장소 간 중복 1회 집계 모듈.

매칭 단위 테스트:
- tests/test_g23b_t004_split_es_dlq.py
- tests/test_g23b_t004_cross_store_duplicates.py
"""

from __future__ import annotations

from typing import Iterable

from collector_agent.verify_loss.models import normalize_id_sequence


def merge_final_stores(
    es_ids: Iterable[str],
    dlq_pre_ids: Iterable[str],
    dlq_post_ids: Iterable[str],
) -> set[str]:
    """ES(E), 정규화 전 DLQ(D1), 정규화 후 DLQ(D2)의 합집합(E ∪ D1 ∪ D2)을 반환한다.

    동일 event_id가 여러 저장소에 중복 존재해도 집합 합집합으로 정확히 한 번만 집계한다.
    """
    es_set = set(normalize_id_sequence(es_ids, "es_ids"))
    dlq_pre_set = set(normalize_id_sequence(dlq_pre_ids, "dlq_pre_ids"))
    dlq_post_set = set(normalize_id_sequence(dlq_post_ids, "dlq_post_ids"))
    return es_set | dlq_pre_set | dlq_post_set
