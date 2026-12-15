"""G23b-T-004: JSON 배열 · NDJSON · 줄별 텍스트 파일에서 event_id 목록을 읽는 모듈.

매칭 단위 테스트: tests/test_g23b_t004_cli.py
"""

from __future__ import annotations

import json
from pathlib import Path

from collector_agent.verify_loss.models import normalize_id_sequence


def load_event_ids_from_file(path: Path) -> list[str]:
    """JSON 배열, NDJSON(`event_id` 필드), 또는 줄별 텍스트에서 event_id 목록을 읽는다."""
    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []

    if raw_text.startswith("["):
        parsed = json.loads(raw_text)
        if not isinstance(parsed, list):
            raise ValueError(f"{path}: JSON 배열 형식이 아닙니다.")
        ids: list[str] = []
        for entry in parsed:
            if isinstance(entry, str):
                ids.append(entry)
            elif isinstance(entry, dict) and "event_id" in entry:
                ids.append(str(entry["event_id"]))
            else:
                raise ValueError(f"{path}: 지원하지 않는 항목 형식입니다: {entry!r}")
        return normalize_id_sequence(ids, str(path))

    ids = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            obj = json.loads(stripped)
            if not isinstance(obj, dict) or "event_id" not in obj:
                raise ValueError(f"{path}: NDJSON 행에 event_id 필드가 없습니다.")
            ids.append(str(obj["event_id"]))
        else:
            ids.append(stripped)
    return normalize_id_sequence(ids, str(path))
