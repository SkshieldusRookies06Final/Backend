"""G23b-T-004: 유실 대조 공통 데이터 모델 · 상태 · 예외 · 저장소 인터페이스."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Protocol, Sequence


class VerificationStatus(str, Enum):
    """유실 대조 결과 상태."""

    PASS = "PASS"
    TIMEOUT = "TIMEOUT"
    QUERY_ERROR = "QUERY_ERROR"


class StorageQueryError(RuntimeError):
    """저장소(raw/ES/DLQ) 조회 중 발생한 오류."""


class StorageQueryBackend(Protocol):
    """저장소별 event_id 조회 인터페이스(실제 Kafka/ES 연동 시 구현체 교체)."""

    def fetch_raw_event_ids(self, start_at: str, end_at: str) -> Sequence[str]:
        """raw 토픽의 레코드별 event_id 목록을 반환한다(중복 포함)."""

    def fetch_es_event_ids(self, start_at: str, end_at: str) -> Iterable[str]:
        """Elasticsearch(E)의 event_id 집합을 반환한다."""

    def fetch_dlq_pre_event_ids(self, start_at: str, end_at: str) -> Iterable[str]:
        """정규화 전 DLQ(D1)의 event_id 집합을 반환한다."""

    def fetch_dlq_post_event_ids(self, start_at: str, end_at: str) -> Iterable[str]:
        """정규화 후 DLQ(D2)의 event_id 집합을 반환한다."""


@dataclass(frozen=True)
class LossCheckResult:
    """유실 대조 결과 요약."""

    passed: bool
    status: VerificationStatus
    origin_count: int
    raw_record_count: int
    raw_unique_count: int
    duplicate_count: int
    final_unique_count: int
    verified_count: int
    unverified_count: int
    unverified_ids: list[str]
    attempts: int = 1
    elapsed_seconds: float = 0.0
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """JSON 직렬화용 사전으로 변환한다."""
        return {
            "passed": self.passed,
            "status": self.status.value,
            "origin_count": self.origin_count,
            "raw_record_count": self.raw_record_count,
            "raw_unique_count": self.raw_unique_count,
            "duplicate_count": self.duplicate_count,
            "final_unique_count": self.final_unique_count,
            "verified_count": self.verified_count,
            "unverified_count": self.unverified_count,
            "unverified_ids": list(self.unverified_ids),
            "attempts": self.attempts,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "failure_reason": self.failure_reason,
        }


def normalize_id_sequence(ids: Iterable[str], name: str) -> list[str]:
    """모든 event_id가 비어 있지 않은 문자열인지 검증하고 앞뒤 공백을 제거한다."""
    normalized: list[str] = []
    for item in ids:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name}에는 비어 있지 않은 문자열 event_id만 허용됩니다.")
        normalized.append(item.strip())
    return normalized
