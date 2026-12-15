"""G-23b-T-004 유실 대조 단위 테스트 공용 도우미."""

from __future__ import annotations

from typing import Iterable, Sequence


class FakeClock:
    """결정론적 폴링·제한시간 검증용 가상 시계."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeStorageBackend:
    """저장소(raw/ES/D1/D2) 조회 응답 시퀀스 및 예외 주입용 대역."""

    def __init__(
        self,
        snapshots: Sequence[dict[str, object]],
        error_on: dict[str, Exception] | None = None,
    ) -> None:
        self._snapshots = list(snapshots)
        self._error_on = error_on or {}
        self._index = 0

    def _current(self) -> dict[str, object]:
        idx = min(self._index, len(self._snapshots) - 1)
        return self._snapshots[idx]

    def fetch_raw_event_ids(self, start_at: str, end_at: str) -> Sequence[str]:
        if "raw" in self._error_on:
            raise self._error_on["raw"]
        return list(self._current()["raw"])  # type: ignore[arg-type]

    def fetch_es_event_ids(self, start_at: str, end_at: str) -> Iterable[str]:
        if "elasticsearch" in self._error_on:
            raise self._error_on["elasticsearch"]
        return list(self._current()["es"])  # type: ignore[arg-type]

    def fetch_dlq_pre_event_ids(self, start_at: str, end_at: str) -> Iterable[str]:
        if "dlq_pre" in self._error_on:
            raise self._error_on["dlq_pre"]
        return list(self._current()["dlq_pre"])  # type: ignore[arg-type]

    def fetch_dlq_post_event_ids(self, start_at: str, end_at: str) -> Iterable[str]:
        if "dlq_post" in self._error_on:
            raise self._error_on["dlq_post"]
        result = list(self._current()["dlq_post"])  # type: ignore[arg-type]
        self._index += 1
        return result


def make_ids(prefix: str, count: int) -> list[str]:
    """지정 접두어와 개수로 테스트용 event_id 목록을 생성한다."""
    return [f"{prefix}-{i:03d}" for i in range(1, count + 1)]
