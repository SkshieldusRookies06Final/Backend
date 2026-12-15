"""G-23b-T-004: 유실 대조 패키지 공개 API.

개별 책임 모듈:
- models: 상태 · 예외 · 백엔드 인터페이스 · 결과 모델 · ID 정규화
- duplicate_counter: raw 레코드/고유/중복 수 계산
- store_merger: 최종 저장소(E ∪ D1 ∪ D2) 병합 · 저장소 간 중복 1회 집계
- id_matcher: 원본(O) vs 최종 합집합 ID 대조 · 단일 스냅샷 판정
- store_fetcher: 4개 저장소 조회 · 조회 예외 래핑
- poller: 제한시간 폴링 · 지연 적재 · 타임아웃 판정
- file_loader: JSON/NDJSON/텍스트 파일 로딩
- reporter: 한국어 터미널 요약 리포트 포맷
- runner: 분리된 모든 모듈을 한 곳에서 호출하는 실제 통합 실행부
"""

from __future__ import annotations

from collector_agent.verify_loss.duplicate_counter import (
    RawDuplicateStats,
    count_raw_duplicates,
)
from collector_agent.verify_loss.file_loader import load_event_ids_from_file
from collector_agent.verify_loss.id_matcher import (
    IdMatchSummary,
    evaluate_loss,
    match_origin_ids,
)
from collector_agent.verify_loss.models import (
    LossCheckResult,
    StorageQueryBackend,
    StorageQueryError,
    VerificationStatus,
    normalize_id_sequence,
)
from collector_agent.verify_loss.poller import verify_no_loss
from collector_agent.verify_loss.reporter import format_report
from collector_agent.verify_loss.runner import main, run_from_backend, run_from_files
from collector_agent.verify_loss.store_fetcher import StoreSnapshot, fetch_all_stores
from collector_agent.verify_loss.store_merger import merge_final_stores

__all__ = [
    "IdMatchSummary",
    "LossCheckResult",
    "RawDuplicateStats",
    "StorageQueryBackend",
    "StorageQueryError",
    "StoreSnapshot",
    "VerificationStatus",
    "count_raw_duplicates",
    "evaluate_loss",
    "fetch_all_stores",
    "format_report",
    "load_event_ids_from_file",
    "main",
    "match_origin_ids",
    "merge_final_stores",
    "normalize_id_sequence",
    "run_from_backend",
    "run_from_files",
    "verify_no_loss",
]
