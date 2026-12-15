"""G23b-T-004: 원본(O) vs 최종 합집합(E ∪ D1 ∪ D2) ID 대조 및 단일 스냅샷 판정 모듈.

매칭 단위 테스트:
- tests/test_g23b_t004_normal.py
- tests/test_g23b_t004_same_count_diff_ids.py
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from collector_agent.verify_loss.duplicate_counter import count_raw_duplicates
from collector_agent.verify_loss.models import (
    LossCheckResult,
    VerificationStatus,
    normalize_id_sequence,
)
from collector_agent.verify_loss.store_merger import merge_final_stores


@dataclass(frozen=True)
class IdMatchSummary:
    """원본(O)과 최종 합집합(F)의 ID 단위 대조 결과."""

    origin_set: set[str]
    verified_set: set[str]
    unverified_ids: list[str]


def match_origin_ids(
    origin_ids: Iterable[str],
    final_union: Iterable[str],
) -> IdMatchSummary:
    """건수 비교가 아닌 실제 event_id 집합으로 O ∩ F(확인)와 O - F(미확인)를 계산한다."""
    origin_set = set(normalize_id_sequence(origin_ids, "origin_ids"))
    if not origin_set:
        raise ValueError("origin_ids는 1건 이상이어야 합니다.")

    final_set = set(normalize_id_sequence(final_union, "final_union"))
    verified_set = origin_set & final_set
    unverified_ids = sorted(origin_set - final_set)
    return IdMatchSummary(
        origin_set=origin_set,
        verified_set=verified_set,
        unverified_ids=unverified_ids,
    )


def evaluate_loss(
    origin_ids: Iterable[str],
    raw_ids: Sequence[str],
    es_ids: Iterable[str],
    dlq_pre_ids: Iterable[str],
    dlq_post_ids: Iterable[str],
    *,
    attempts: int = 1,
    elapsed_seconds: float = 0.0,
    timed_out: bool = False,
) -> LossCheckResult:
    """단일 조회 스냅샷에 대해 O - (E ∪ D1 ∪ D2) 및 중복 수를 계산한다."""
    raw_stats = count_raw_duplicates(raw_ids)
    final_union = merge_final_stores(es_ids, dlq_pre_ids, dlq_post_ids)
    matched = match_origin_ids(origin_ids, final_union)

    if not matched.unverified_ids:
        return LossCheckResult(
            passed=True,
            status=VerificationStatus.PASS,
            origin_count=len(matched.origin_set),
            raw_record_count=raw_stats.record_count,
            raw_unique_count=raw_stats.unique_count,
            duplicate_count=raw_stats.duplicate_count,
            final_unique_count=len(final_union),
            verified_count=len(matched.verified_set),
            unverified_count=0,
            unverified_ids=[],
            attempts=attempts,
            elapsed_seconds=elapsed_seconds,
            failure_reason=None,
        )

    reason_prefix = "제한 시간 초과" if timed_out else "미확인 ID 존재"
    return LossCheckResult(
        passed=False,
        status=VerificationStatus.TIMEOUT,
        origin_count=len(matched.origin_set),
        raw_record_count=raw_stats.record_count,
        raw_unique_count=raw_stats.unique_count,
        duplicate_count=raw_stats.duplicate_count,
        final_unique_count=len(final_union),
        verified_count=len(matched.verified_set),
        unverified_count=len(matched.unverified_ids),
        unverified_ids=matched.unverified_ids,
        attempts=attempts,
        elapsed_seconds=elapsed_seconds,
        failure_reason=(
            f"{reason_prefix}: 미확인 ID {len(matched.unverified_ids)}건 "
            "(검증 실패 처리, 확정 유실로 단정하지 않음)"
        ),
    )
