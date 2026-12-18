"""G18-T-004 인수조건: 실행 정보 검증데이터 기록 확인."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

from gotestwaf.ground_truth import build_ground_truth_payload, post_ground_truth
from gotestwaf.runner import RunConfig


def test_gotestwaf_writes_ground_truth_row() -> None:
    """G18-T-004: 실행 시작·종료, 기법, 용도, 기대 규칙, 출발지 검증데이터 기록 확인."""
    config = RunConfig(
        target_url="https://juice-alb.example.internal",
        purpose="eval",
        technique="sqli",
        expected_rules=[],
    )
    started_at = datetime(2026, 12, 17, 6, 0, 0, tzinfo=timezone.utc)
    ended_at = started_at + timedelta(seconds=35)
    ec2_public_ip = "198.51.100.42"

    payload = build_ground_truth_payload(
        config=config,
        source_ip=ec2_public_ip,
        started_at=started_at,
        ended_at=ended_at,
    )

    recorded_rows: list[dict[str, object]] = []

    def mock_ground_truth_api(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        row = json.loads(body.decode("utf-8"))
        recorded_rows.append(row)
        return 201, json.dumps({"id": "gt-100", "written_at": "2026-12-17T06:00:36Z"})

    result = post_ground_truth(
        endpoint_url="https://report.example.internal/ground-truth",
        token="analyst-token",
        payload=payload,
        sender=mock_ground_truth_api,
    )

    assert result["id"] == "gt-100"
    assert len(recorded_rows) == 1
    row = recorded_rows[0]
    assert row["tool"] == "gotestwaf"
    assert row["purpose"] == "eval"
    assert row["technique"] == "sqli"
    assert row["expected_rules"] == ["R-006"]
    assert row["target"] == ec2_public_ip
    assert row["started_at"] == "2026-12-17T06:00:00Z"
    assert row["ended_at"] == "2026-12-17T06:00:35Z"
    assert row["source_dataset"] is None
