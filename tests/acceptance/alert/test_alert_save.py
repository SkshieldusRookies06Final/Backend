"""G-07a — 알림 처리 작업이 탐지 결과 한 건을 알림 한 건으로 저장한다."""
import json

from .conftest import detection


def test_alert_new_message_creates_row(alert_db, alert_topic):
    m = detection(priority="P2", response="notify")
    alert_topic.put(m)
    alert_topic.wait_consumed()

    [row] = alert_db.rows("detection_id = %s", m["detection_id"])
    assert row["status"] == "NEW"
    assert row["priority"] == "P2"  # 메시지의 값 그대로
    assert row["rule_id"] == m["rule_id"]
    assert row["group_key"] == m["group"]
    assert row["matched_rules"] == m["matched_rules"]
    assert row["response"] == "notify"
    assert row["assignee_id"] is None and row["verdict"] is None and row["ml_probability"] is None
    assert alert_db.count() == 1

    history = alert_db.sql("SELECT from_status, to_status, changed_by FROM alert.alert_history WHERE alert_id = %s",
                           row["id"])
    assert history == [(None, "NEW", "SYSTEM")]


def test_alert_same_target_open_alert_still_creates_row(alert_db, alert_topic):
    group = {"cloud_account": "123456789012"}
    before = alert_db.insert(status="NEW", rule_id="R-002", group=group)

    m = detection(rule_id="R-002", group=group)
    alert_topic.put(m)
    alert_topic.wait_consumed()

    assert alert_db.count() == 2
    [new] = alert_db.rows("detection_id = %s", m["detection_id"])
    assert new["status"] == "NEW" and new["id"] != before
    [(status,)] = alert_db.sql("SELECT status FROM alert.alerts WHERE id = %s", before)
    assert status == "NEW"  # 앞 알림은 그대로
    assert alert_db.history_count("alert_id = %s", before) == 0


def test_alert_same_detection_id_saved_once(alert_db, alert_topic, dlq):
    m = detection()
    value = json.dumps(m)
    alert_topic.put(value, key="R-002|same")
    alert_topic.put(value, key="R-002|same")
    alert_topic.wait_consumed()

    assert alert_db.count() == 1
    assert alert_db.history_count() == 1
    assert dlq.records() == []
