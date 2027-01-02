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


def test_helper_ml_mock_scripts_and_records():
    """흉내 ML 서버(G07a-T-004): 정해 둔 응답을 차례로 돌려주고, 늦게 답하고, 받은 본문을 그대로 기록한다."""
    import socket
    import threading
    import time

    import requests

    from . import ml_mock
    from .conftest import MlMock

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    threading.Thread(target=ml_mock.serve, args=(port,), daemon=True).start()
    mock = MlMock(f"http://127.0.0.1:{port}")
    for _ in range(50):
        try:
            mock.reset()
            break
        except requests.ConnectionError:
            time.sleep(0.1)

    mock.script({"status": 500, "body": {"error": "x"}},
                {"status": 200, "body": {"probability": 0.87}},
                {"status": 200, "body": {"probability": 0.1}, "delay": 1.5})
    url = f"http://127.0.0.1:{port}/predict"
    body = '{"detection_id": "a",  "engine":"simple"}'  # 공백까지 그대로 기록되는지 본다
    assert requests.post(url, data=body, headers={"Content-Type": "application/json"}, timeout=5).status_code == 500
    assert requests.post(url, data=body, headers={"Content-Type": "application/json"}, timeout=5).json() == {"probability": 0.87}
    with pytest.raises(requests.Timeout):
        requests.post(url, data=body, headers={"Content-Type": "application/json"}, timeout=0.5)
    assert requests.post(url, data=body, timeout=5).status_code == 503  # 다 떨어지면 ML이 없는 것처럼

    got = mock.wait_requests(4)
    assert [r["body"] for r in got] == [body] * 4
    assert got[0]["path"] == "/predict" and got[0]["content_type"] == "application/json"
    mock.reset()
    assert mock.requests() == []
