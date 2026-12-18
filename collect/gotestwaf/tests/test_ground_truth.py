"""G18-T-004: GoTestWAF 검증 데이터 페이로드 조립 및 전송 단위 테스트."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from gotestwaf.ground_truth import (
    GroundTruthPostError,
    build_ground_truth_payload,
    post_ground_truth,
)
from gotestwaf.runner import PreconditionError, RunConfig


def _make_config(
    purpose: str = "eval",
    technique: str = "sqli",
    expected_rules: list[str] | None = None,
) -> RunConfig:
    return RunConfig(
        target_url="https://juice-alb.example.internal",
        purpose=purpose,
        technique=technique,
        expected_rules=expected_rules if expected_rules is not None else [],
    )


def test_build_ground_truth_payload_resolves_rules_and_formats_utc() -> None:
    """expected_rules가 비어 있으면 기법·용도로 자동 결정하고 UTC Z 포맷을 사용한다."""
    started = datetime(2026, 12, 17, 5, 0, 0, tzinfo=timezone.utc)
    ended = started + timedelta(seconds=45)

    payload = build_ground_truth_payload(
        _make_config(purpose="eval", technique="sqli"),
        source_ip="203.0.113.10",
        started_at=started,
        ended_at=ended,
    )

    assert payload == {
        "started_at": "2026-12-17T05:00:00Z",
        "ended_at": "2026-12-17T05:00:45Z",
        "tool": "gotestwaf",
        "purpose": "eval",
        "technique": "sqli",
        "target": "203.0.113.10",
        "expected_rules": ["R-006"],
        "source_dataset": None,
    }


def test_build_ground_truth_payload_uses_r010_for_demo() -> None:
    """차단 후 재접근 시연(demo)은 R-010을 기대 규칙으로 기록한다."""
    started = datetime(2026, 12, 17, 5, 5, 0, tzinfo=timezone.utc)
    ended = started + timedelta(seconds=10)

    payload = build_ground_truth_payload(
        _make_config(purpose="demo", technique="sqli"),
        source_ip="203.0.113.10",
        started_at=started,
        ended_at=ended,
    )

    assert payload["purpose"] == "demo"
    assert payload["expected_rules"] == ["R-010"]


def test_build_ground_truth_payload_rejects_invalid_inputs() -> None:
    """빈 target, 시간 역전, 빈 technique는 PreconditionError를 발생시킨다."""
    t0 = datetime(2026, 12, 17, 5, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=30)

    with pytest.raises(PreconditionError):
        build_ground_truth_payload(_make_config(), source_ip="  ", started_at=t0, ended_at=t1)

    with pytest.raises(PreconditionError):
        build_ground_truth_payload(_make_config(), source_ip="203.0.113.10", started_at=t1, ended_at=t0)

    with pytest.raises(PreconditionError):
        build_ground_truth_payload(_make_config(technique=" "), source_ip="203.0.113.10", started_at=t0, ended_at=t1)


def test_post_ground_truth_sends_bearer_token_and_handles_errors() -> None:
    """Bearer 토큰과 JSON 본문을 전송하고 201 응답을 파싱하며, 오류 시 예외를 발생시킨다."""
    captured: dict[str, object] = {}

    def fake_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        captured["url"] = url
        captured["headers"] = headers
        captured["body"] = json.loads(body.decode("utf-8"))
        return 201, '{"id": "gt-001", "is_late": false}'

    payload = {"tool": "gotestwaf", "purpose": "eval"}
    resp = post_ground_truth(
        "https://api.example.internal/ground-truth",
        "secret-jwt",
        payload,
        sender=fake_sender,
    )

    assert resp == {"id": "gt-001", "is_late": False}
    assert captured["url"] == "https://api.example.internal/ground-truth"
    assert captured["headers"] == {
        "Content-Type": "application/json",
        "Authorization": "Bearer secret-jwt",
    }
    assert captured["body"] == payload

    def error_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        return 400, '{"code": "INVALID_PARAM"}'

    with pytest.raises(GroundTruthPostError):
        post_ground_truth("https://api.example.internal/ground-truth", "secret-jwt", payload, sender=error_sender)
