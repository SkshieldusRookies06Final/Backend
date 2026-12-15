"""G23b-T-004: Kafka raw 토픽 레코드 수 · 고유 수 · 중복(재전송) 수 계산 모듈.

매칭 단위 테스트: tests/test_g23b_t004_duplicate.py
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from collector_agent.verify_loss.models import normalize_id_sequence


@dataclass(frozen=True)
class RawDuplicateStats:
    """Kafka raw 토픽의 레코드/고유/중복 건수 요약."""

    record_count: int
    unique_count: int
    duplicate_count: int


def count_raw_duplicates(raw_ids: Sequence[str]) -> RawDuplicateStats:
    """raw 토픽 event_id 목록에서 레코드 수, 고유 수, 중복 수(재전송 건수)를 계산한다."""
    raw_list = normalize_id_sequence(raw_ids, "raw_ids")
    record_count = len(raw_list)
    unique_count = len(set(raw_list))
    return RawDuplicateStats(
        record_count=record_count,
        unique_count=unique_count,
        duplicate_count=record_count - unique_count,
    )
