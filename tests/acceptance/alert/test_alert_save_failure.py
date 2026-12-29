"""G-07b — 형식이 틀린 탐지 결과는 정규화 후 DLQ로 가고, 뒤의 메시지는 저장된다."""
import json
import time

from .conftest import detection


def test_alert_invalid_message_goes_to_dlq(alert_db, alert_topic, dlq):
    bad = detection()
    del bad["detection_id"]
    bad_value = json.dumps(bad)
    good = detection()

    put_at_ms = time.time() * 1000
    alert_topic.put(bad_value, key="R-002|invalid")  # 같은 키 — 같은 파티션에 차례로
    alert_topic.put(json.dumps(good), key="R-002|invalid")
    alert_topic.wait_consumed()

    [sent] = dlq.of(bad_value)
    assert sent["stage"] == "alert_save"
    assert sent["reason"] == "ALERT_INVALID"
    assert sent["key"] == "cloudtrail"
    # 다시 시도하지 않는다 — 첫 다시 시도까지 1초를 기다리지 않고 DLQ로 갔다
    assert sent["timestamp_ms"] - put_at_ms < 1000
    assert alert_db.count() == 1
    assert alert_db.count("detection_id = %s", good["detection_id"]) == 1
