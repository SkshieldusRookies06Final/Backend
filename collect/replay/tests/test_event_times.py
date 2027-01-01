from datetime import datetime, timezone

import pytest

from replay.event_times import replay_start_time, set_event_times

START = datetime(2026, 12, 13, 1, 0, tzinfo=timezone.utc)

# eventTime이 1밀리초씩 늘어난 값으로 바뀌는지 확인
def test_set_event_times():
    records = [
        {"eventName": "A", "eventTime": "2023-07-10T10:00:01Z"},
        {"eventName": "B", "eventTime": "2023-07-10T10:00:05Z"},
    ]

    assert set_event_times(records, START) == [
        {"eventName": "A", "eventTime": "2026-12-13T01:00:00.001Z"},
        {"eventName": "B", "eventTime": "2026-12-13T01:00:00.002Z"},
    ]

# R-102 규칙 파일은 5분 구간이 시작하는 시각에 시작하는지 확인
@pytest.mark.parametrize("now, expected", [
    # 구간 중간이면 다음 구간의 시작
    (datetime(2026, 12, 13, 1, 3, 20, tzinfo=timezone.utc),
     datetime(2026, 12, 13, 1, 5, tzinfo=timezone.utc)),
    # 구간의 시작이면 바로 시작
    (datetime(2026, 12, 13, 1, 5, tzinfo=timezone.utc),
     datetime(2026, 12, 13, 1, 5, tzinfo=timezone.utc)),
])
def test_r102_starts_at_window(now, expected):
    assert replay_start_time("R-102", now) == expected

# 다른 규칙 파일은 기다리지 않는지 확인
def test_other_rule_starts_now():
    now = datetime(2026, 12, 13, 1, 3, 20, tzinfo=timezone.utc)

    assert replay_start_time("R-001", now) == now
    assert replay_start_time(None, now) == now    # 대조군은 규칙이 없음
