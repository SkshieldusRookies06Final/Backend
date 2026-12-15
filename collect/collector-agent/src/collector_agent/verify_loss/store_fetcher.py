"""G23b-T-004: 4개 저장소(raw/ES/D1/D2) 일괄 조회 및 조회 예외 래핑 모듈.

매칭 단위 테스트: tests/test_g23b_t004_query_failure.py
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable

from collector_agent.verify_loss.models import (
    StorageQueryBackend,
    StorageQueryError,
    normalize_id_sequence,
)


@dataclass(frozen=True)
class StoreSnapshot:
    """한 시점에 4개 저장소에서 조회한 event_id 스냅샷."""

    raw_ids: list[str]
    es_ids: set[str]
    dlq_pre_ids: set[str]
    dlq_post_ids: set[str]


def fetch_all_stores(
    backend: StorageQueryBackend,
    start_at: str,
    end_at: str,
) -> StoreSnapshot:
    """raw, Elasticsearch, D1, D2를 순차 조회한다. 하나라도 실패하면 StorageQueryError를 발생시킨다."""
    stores: list[tuple[str, Callable[[str, str], Iterable[str]]]] = [
        ("raw", backend.fetch_raw_event_ids),
        ("elasticsearch", backend.fetch_es_event_ids),
        ("dlq_pre", backend.fetch_dlq_pre_event_ids),
        ("dlq_post", backend.fetch_dlq_post_event_ids),
    ]
    fetched: dict[str, list[str]] = {}
    for store_name, fetcher in stores:
        try:
            fetched[store_name] = normalize_id_sequence(
                fetcher(start_at, end_at),
                f"{store_name}_ids",
            )
        except Exception as exc:
            raise StorageQueryError(f"{store_name} 조회 실패: {exc}") from exc

    return StoreSnapshot(
        raw_ids=fetched["raw"],
        es_ids=set(fetched["elasticsearch"]),
        dlq_pre_ids=set(fetched["dlq_pre"]),
        dlq_post_ids=set(fetched["dlq_post"]),
    )
