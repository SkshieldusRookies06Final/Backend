"""G-07a — 새 알림의 정탐 확률을 ML 서비스에 요청해 저장한다(G07a-T-004 · ADR-177 · ADR-178).

진짜 ML 서비스 대신 흉내 ML 서버(ml_mock.py)를 쓴다. 진짜 ML 서비스와 이어 보는 것은 G-36의 행이다.
알림 처리 작업은 응답을 기다리지 않고 다음 메시지로 가므로, 시험은 오프셋 커밋을 기다린 뒤 확률이 붙을 때까지 따로 기다린다.
"""
import json
import time

from .conftest import detection

ML_PREDICT_TIMEOUT_SECONDS = 3  # ml_predict_timeout_seconds(G-07 명세 "정해진 값")


def web_detection(**changes):
    """웹 로그의 한 건 규칙 탐지 결과. http_method · url_path · url_query는 테이블에 두지 않지만 ML 요청 본문에는 그대로 간다(ADR-167)."""
    base = dict(rule_id="R-010", engine="simple", source_type="web", priority="P2",
                group={"src_ip": "203.0.113.7"}, matched_rules=["R-010"],
                http_method="GET", url_path="/rest/products/search", url_query="q=%27%20OR%201%3D1--")
    base.update(changes)
    return detection(**base)


def wait_probability(alert_db, detection_id, timeout=10):
    """그 알림의 ml_probability가 채워질 때까지 기다린다. 끝내 비어 있으면 그 행을 돌려준다."""
    until = time.monotonic() + timeout
    while True:
        [row] = alert_db.rows("detection_id = %s", detection_id)
        if row["ml_probability"] is not None or time.monotonic() > until:
            return row
        time.sleep(0.3)


def test_alert_probability_saved_after_alert_created(alert_db, alert_topic, ml_mock):
    ml_mock.script({"status": 200, "body": {"probability": 0.87}})
    m = web_detection()
    alert_topic.put(m)
    alert_topic.wait_consumed()

    row = wait_probability(alert_db, m["detection_id"])
    assert alert_db.count() == 1
    assert row["ml_probability"] == 0.87
    assert row["status"] == "NEW"
    assert row["updated_at"] == row["created_at"]  # 고친 시각 그대로 — 정탐 확률만 고친다
    assert alert_db.history_count("alert_id = %s", row["id"]) == 1  # 이력은 만들 때의 한 줄뿐

    [req] = ml_mock.requests()
    assert req["method"] == "POST" and req["path"] == "/predict"
    assert (req["content_type"] or "").startswith("application/json")
    assert json.loads(req["body"]) == m  # 받은 메시지를 고치지 않고 그대로(http_method · url_path · url_query 포함)


def test_alert_threshold_alert_not_sent_to_ml(alert_db, alert_topic, ml_mock):
    m = detection(rule_id="R-101", engine="threshold", matched_rules=["R-101"])
    alert_topic.put(m)
    alert_topic.wait_consumed()
    time.sleep(ML_PREDICT_TIMEOUT_SECONDS)  # 요청을 보냈다면 이 안에 흉내 서버에 닿는다

    [row] = alert_db.rows("detection_id = %s", m["detection_id"])
    assert alert_db.count() == 1
    assert row["ml_probability"] is None
    assert ml_mock.requests() == []


def test_alert_ml_failure_leaves_probability_empty(alert_db, alert_topic, dlq, ml_mock):
    ml_mock.script(
        {"status": 500, "body": {"error": "boom"}},
        {"status": 200, "body": {"probability": 1.5}},  # 0 이상 1 이하가 아니다
        # 범위 안의 값이지만 ml_predict_timeout_seconds보다 늦다 — 기다렸다가 저장하면 이 시험이 잡는다
        {"status": 200, "body": {"probability": 0.4}, "delay": ML_PREDICT_TIMEOUT_SECONDS + 3},
    )
    sent = [web_detection() for _ in range(3)]
    for m in sent:
        alert_topic.put(m)
    alert_topic.wait_consumed()

    ml_mock.wait_requests(3)
    time.sleep(ML_PREDICT_TIMEOUT_SECONDS + 4)  # 늦은 응답이 실제로 돌아온 뒤에 본다

    rows = alert_db.rows()
    assert len(rows) == 3
    assert {r["detection_id"].strip() for r in rows} == {m["detection_id"] for m in sent}
    assert all(r["ml_probability"] is None for r in rows)
    assert all(r["status"] == "NEW" for r in rows)
    assert len(ml_mock.requests()) == 3  # 다시 시도 없음
    assert dlq.records() == []
