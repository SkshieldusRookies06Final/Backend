"""G07a-T-003 — 알림 시험 도우미의 단위 시험. 인수조건 행이 아니다(도우미가 뜻대로 도는지만 본다)."""
import re

import psycopg2
import pytest

from .conftest import ALERTS_TOPIC, REQUIRED, detection, end_offsets


def test_helper_detection_has_required_nine():
    m = detection()
    assert set(REQUIRED) <= set(m)
    assert re.fullmatch(r"[0-9a-f]{64}", m["detection_id"])
    assert detection()["detection_id"] != m["detection_id"]
    assert m["occurred_at"].endswith("Z") and m["detected_at"].endswith("Z")


def test_helper_detection_changes_and_drops():
    m = detection(priority="P3", detection_id=None)
    assert m["priority"] == "P3"
    assert "detection_id" not in m


def test_helper_insert_keeps_status_columns(alert_db):
    new = alert_db.insert(status="NEW")
    ack = alert_db.insert(status="ACK", assignee_id="u1")
    closed = alert_db.insert(status="CLOSED", ml_probability=0.5)
    rows = {r["id"]: r for r in alert_db.rows()}
    assert rows[new]["assignee_id"] is None
    assert rows[ack]["assignee_id"] == "u1" and rows[ack]["verdict"] is None
    assert rows[closed]["assignee_id"] and rows[closed]["verdict"] == "TRUE_POSITIVE"
    assert rows[closed]["ml_probability"] == 0.5
    # 상태와 열의 관계를 어기면 DB가 막는다 — 도우미가 채워 주지 않은 값은 그대로 간다
    with pytest.raises(psycopg2.errors.CheckViolation):
        alert_db.insert(status="NEW", assignee_id="u1")


def test_helper_reset_empties_tables(alert_db):
    alert_db.insert()
    alert_db.reset()
    assert alert_db.count() == 0 and alert_db.history_count() == 0


def test_helper_put_waits_until_consumed(alert_db, alert_topic, dlq):
    before = end_offsets(ALERTS_TOPIC)
    m = detection()
    part, off = alert_topic.put(m)
    assert off >= before[part]
    alert_topic.wait_consumed()
    assert alert_topic.committed()[part] >= off + 1
    assert alert_db.count("detection_id = %s", m["detection_id"]) == 1
    assert dlq.records(wait=0.5) == []
