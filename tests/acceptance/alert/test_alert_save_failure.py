"""G-07b — 알림 저장이 실패하거나 잡이 다시 떠도 알림을 잃지 않는다.

test_detect_db_outage_reprocesses_batch · test_detect_restart_resumes_from_checkpoint는 컨테이너를 내리고 올린다.
호스트에서 sh tests/acceptance/alert/run_with_host.sh -k <이름>으로 돌린다(그냥 돌리면 건너뛴다).
"""
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from .conftest import NORMALIZED_TOPIC, detection, end_offsets, produce, utc

ALERT_SAVE_RETRY = 3  # alert_save_retry — 간격 1 · 2 · 4초
DETECT_SERVICE = os.environ.get("DETECT_SERVICE", "detect-job")


@pytest.fixture
def failing_history(alert_db):
    """상태 변경 이력 저장을 늘 실패하게 한다. 시도마다 시퀀스를 하나 올린다(시퀀스는 롤백되지 않는다).

    함수는 관리 계정의 권한으로 돈다(SECURITY DEFINER). 알림 처리 작업의 계정에는 이 시퀀스 권한이 없다.
    돌려준 함수를 부르면 실패를 푼다. 시험이 끝나면 늘 되돌린다.
    """
    alert_db.sql("""
        DROP SEQUENCE IF EXISTS alert.test_history_attempts;
        CREATE SEQUENCE alert.test_history_attempts;
        CREATE OR REPLACE FUNCTION alert.test_fail_history() RETURNS trigger
          LANGUAGE plpgsql SECURITY DEFINER AS $$
        BEGIN
          PERFORM nextval('alert.test_history_attempts');
          RAISE EXCEPTION 'test: alert_history insert blocked';
        END $$;
        DROP TRIGGER IF EXISTS test_fail_history ON alert.alert_history;
        CREATE TRIGGER test_fail_history BEFORE INSERT ON alert.alert_history
          FOR EACH ROW EXECUTE FUNCTION alert.test_fail_history();
    """)

    def attempts():
        [(called, n)] = alert_db.sql("SELECT is_called, last_value FROM alert.test_history_attempts")
        return n if called else 0

    def heal():
        alert_db.sql("DROP TRIGGER IF EXISTS test_fail_history ON alert.alert_history")

    yield attempts, heal
    heal()
    alert_db.sql("DROP FUNCTION IF EXISTS alert.test_fail_history(); DROP SEQUENCE IF EXISTS alert.test_history_attempts")


def test_alert_save_failure_goes_to_dlq(alert_db, alert_topic, dlq, failing_history):
    attempts, heal = failing_history
    first, second = detection(), detection()
    assert first["detection_id"] != second["detection_id"]
    first_value = json.dumps(first)

    started = time.monotonic()
    alert_topic.put(first_value, key="R-002|save-failure")
    alert_topic.wait_consumed(timeout=60)
    took = time.monotonic() - started

    assert alert_db.count() == 0
    assert attempts() == 1 + ALERT_SAVE_RETRY
    assert took >= 1 + 2 + 4
    [sent] = dlq.of(first_value)
    assert sent["stage"] == "alert_save"
    assert sent["reason"] == "ALERT_SAVE_FAILED"
    assert sent["key"] == "cloudtrail"

    heal()
    alert_topic.put(json.dumps(second), key="R-002|save-failure")
    alert_topic.wait_consumed()
    assert alert_db.count() == 1
    assert alert_db.count("detection_id = %s", second["detection_id"]) == 1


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


def test_detect_db_outage_reprocesses_batch(alert_db, alert_topic, dlq, host):
    messages = [detection() for _ in range(10)]
    assert len({m["detection_id"] for m in messages}) == 10

    host.stop("postgres")
    for m in messages:
        alert_topic.put(m)
    # 알림 처리 작업이 첫 메시지의 저장에 실패하고 다시 시도하는 사이(간격 합 7초 안)에 다시 올린다
    time.sleep(1.5)
    host.start("postgres")

    alert_topic.wait_consumed(timeout=120)
    assert alert_db.count() == 10
    assert alert_db.count("detection_id = ANY(%s)", [m["detection_id"] for m in messages]) == 10
    assert dlq.records() == []


def root_event(n, at):
    """R-002(루트 계정 사용)에 걸리는 정규화 이벤트 한 건(02-1_EventSchema.md). 이벤트마다 다르다."""
    raw = json.dumps({"eventVersion": "1.08", "eventTime": utc(at), "eventName": "ListBuckets",
                      "eventSource": "s3.amazonaws.com", "awsRegion": "ap-northeast-2",
                      "sourceIPAddress": "203.0.113.7", "recipientAccountId": "123456789012",
                      "userIdentity": {"type": "Root", "accountId": "123456789012"},
                      "eventID": str(uuid.uuid4())})
    return {
        "event_id": hashlib.sha256(raw.encode()).hexdigest(),
        "@timestamp": utc(at),
        "event_count": 1,
        "ingested_at": utc(datetime.now(timezone.utc)),
        "source_type": "cloudtrail",
        "host": "s3.amazonaws.com",
        "action": "success",
        "event_name": "ListBuckets",
        "src_ip": "203.0.113.7",
        "user": "root",
        "user_type": "Root",
        "cloud_account": "123456789012",
        "cloud_region": "ap-northeast-2",
        "message": f"root ListBuckets #{n}",
        "raw": raw,
    }


def test_detect_restart_resumes_from_checkpoint(alert_db, alert_topic, dlq, host):
    # 탐지 작업(G-06b)이 컴포즈에 없으면 건너뛴다
    host.stop(DETECT_SERVICE)
    host.stop("alert-save")
    if NORMALIZED_TOPIC not in _topics():
        pytest.skip(f"{NORMALIZED_TOPIC} 토픽이 없다(G-01)")

    start = datetime.now(timezone.utc) - timedelta(minutes=1)
    for n in range(20):
        produce(NORMALIZED_TOPIC, json.dumps(root_event(n, start + timedelta(seconds=n))), "203.0.113.7")

    host.start(DETECT_SERVICE)
    host.start("alert-save")

    until = time.monotonic() + 180
    while alert_db.count("rule_id = 'R-002'") < 20 and time.monotonic() < until:
        time.sleep(1)
    time.sleep(3)  # 더 생기지 않는지 본다
    assert alert_db.count("rule_id = 'R-002'") == 20
    assert alert_db.sql("SELECT count(DISTINCT detection_id) FROM alert.alerts")[0][0] == 20
    assert dlq.records() == []


def _topics():
    try:
        end_offsets(NORMALIZED_TOPIC)
        return {NORMALIZED_TOPIC}
    except Exception:
        return set()
