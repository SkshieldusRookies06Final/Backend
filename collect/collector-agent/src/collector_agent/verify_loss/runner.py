"""G23b-T-004: 분리된 유실 대조 모듈들을 한 곳에서 불러와 실제 실행하는 통합 실행부.

호출 구조:
- 파일 기반 실제 실행: run_from_files() → file_loader → id_matcher(duplicate_counter, store_merger)
- 저장소 백엔드 실시간 실행: run_from_backend() → poller(store_fetcher, id_matcher)
- CLI 진입점: main() → run_from_files() → reporter / JSON 출력
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Callable, Iterable, Sequence

from collector_agent.verify_loss.file_loader import load_event_ids_from_file
from collector_agent.verify_loss.id_matcher import evaluate_loss
from collector_agent.verify_loss.models import LossCheckResult, StorageQueryBackend
from collector_agent.verify_loss.poller import verify_no_loss
from collector_agent.verify_loss.reporter import format_report


def run_from_files(
    *,
    origin_path: Path,
    raw_path: Path,
    es_path: Path,
    dlq_pre_path: Path,
    dlq_post_path: Path,
) -> LossCheckResult:
    """오프라인 파일 5개(원본/raw/ES/D1/D2)를 읽어 유실 대조 전체 파이프라인을 실행한다."""
    origin_ids = load_event_ids_from_file(origin_path)
    raw_ids = load_event_ids_from_file(raw_path)
    es_ids = load_event_ids_from_file(es_path)
    dlq_pre_ids = load_event_ids_from_file(dlq_pre_path)
    dlq_post_ids = load_event_ids_from_file(dlq_post_path)

    return evaluate_loss(
        origin_ids=origin_ids,
        raw_ids=raw_ids,
        es_ids=es_ids,
        dlq_pre_ids=dlq_pre_ids,
        dlq_post_ids=dlq_post_ids,
    )


def run_from_backend(
    origin_ids: Iterable[str],
    backend: StorageQueryBackend,
    *,
    start_at: str,
    end_at: str,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 1.0,
    retry_on_query_error: bool = False,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> LossCheckResult:
    """실제 Kafka/ES 백엔드 구현체를 연결해 제한시간 폴링 유실 대조를 실행한다."""
    return verify_no_loss(
        origin_ids,
        backend,
        start_at=start_at,
        end_at=end_at,
        timeout_seconds=timeout_seconds,
        poll_interval_seconds=poll_interval_seconds,
        retry_on_query_error=retry_on_query_error,
        clock=clock,
        sleeper=sleeper,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="G-23b-T-004: 원본(O) 대비 raw/ES/DLQ 유실 대조 실제 실행 CLI"
    )
    parser.add_argument("--origin", type=Path, required=True, help="원본 event_id 목록 파일")
    parser.add_argument("--raw", type=Path, required=True, help="Kafka raw event_id 목록 파일")
    parser.add_argument("--es", type=Path, required=True, help="Elasticsearch(E) event_id 파일")
    parser.add_argument("--dlq-pre", type=Path, required=True, help="정규화 전 DLQ(D1) 파일")
    parser.add_argument("--dlq-post", type=Path, required=True, help="정규화 후 DLQ(D2) 파일")
    parser.add_argument("--json", action="store_true", help="JSON 형식으로 출력")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """실제 파일 기반 유실 대조 통합 CLI 진입점."""
    args = _build_arg_parser().parse_args(argv)
    try:
        result = run_from_files(
            origin_path=args.origin,
            raw_path=args.raw,
            es_path=args.es,
            dlq_pre_path=args.dlq_pre,
            dlq_post_path=args.dlq_post,
        )
    except Exception as exc:
        print(f"실행 오류: {exc}")
        return 1

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(format_report(result))
    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
