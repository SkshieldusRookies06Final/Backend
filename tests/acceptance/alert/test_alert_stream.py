"""G-07e — 새 알림이 새로 고침 없이 목록에 뜬다. 시험 이름은 스토리 파일(G-07e)의 인수조건과 같다."""
import json
import time
from datetime import datetime

from .conftest import agent_headers, detection

STREAM_TARGET_SECONDS = 3  # alert_stream_target_seconds(G-07 "정해진 값")
WAIT_SECONDS = 10  # 늦게 와도 얼마나 늦었는지 보이도록 목표보다 길게 기다린다


def receive(stream, detection_id):
    """그 탐지 결과의 알림이 올 때까지 스트림을 읽어 (event, id, 알림, 받은 시각)을 돌려준다."""
    until = time.monotonic() + WAIT_SECONDS
    event = {}
    for raw in stream.iter_lines():
        received_at = time.time()
        assert time.monotonic() < until, f"{WAIT_SECONDS}초 안에 새 알림이 스트림으로 오지 않았다"
        line = raw.decode("utf-8")
        if not line:  # 빈 줄이면 이벤트 하나가 끝난다
            event = {}
            continue
        name, _, value = line.partition(":")  # ': ping'은 이름이 빈 주석 줄이다
        event[name] = value.strip()
        if name == "data":
            alert = json.loads(event["data"])
            if alert["detection_id"] == detection_id:
                return event.get("event"), event.get("id"), alert, received_at
    raise AssertionError("새 알림이 오기 전에 스트림이 끊겼다")


def test_alert_stream_delivers_within_target(alert_db, alert_topic, gateway, agent_a):
    headers = {**agent_headers(agent_a), "Accept": "text/event-stream"}
    with gateway.get("/alerts/stream", headers=headers, stream=True) as stream:
        assert stream.status_code == 200

        m = detection()  # detected_at은 지금이다
        alert_topic.put(m)
        event, event_id, alert, received_at = receive(stream, m["detection_id"])

    # 알림 처리 작업이 저장한 그 알림이다
    [row] = alert_db.rows("detection_id = %s", m["detection_id"])
    assert event == "alert.created"
    assert event_id == str(row["id"])
    assert alert["id"] == row["id"]

    detected_at = datetime.fromisoformat(m["detected_at"].replace("Z", "+00:00")).timestamp()
    delay = received_at - detected_at
    print(f"화면 전달 {delay:.2f}초")
    assert delay <= STREAM_TARGET_SECONDS, f"화면 전달에 {delay:.2f}초 걸렸다"
