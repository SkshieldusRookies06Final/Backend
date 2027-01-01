# G13a-T-001 수용 기준 인수 시험
# 기준: Document main e6d36ee (G13a-T-001: test_collect_waf_no_ack_keeps_position)
# 패턴: tests/acceptance/collect/test_collect_no_ack.py (CloudTrail)과 동일한 무응답 브로커 방식

import json
import socket
import threading
import time

import pytest

from collector_agent import sender
from collector_agent.checkpoint import save_checkpoint, send_and_save

WAIT_LIMIT_SECONDS = 120  # 재전송을 기다리는 최대 시간(넘으면 실패)

SAMPLE_WAF_RAW = json.dumps(
    {
        "timestamp": 1797552000000,
        "webaclId": (
            "arn:aws:wafv2:ap-northeast-2:123456789012:"
            "regional/webacl/Login-acl/00000000-0000-4000-8000-000000000001"
        ),
        "terminatingRuleId": "Default_Action",
        "action": "ALLOW",
        "httpRequest": {
            "clientIp": "198.51.100.10",
            "country": "KR",
            "httpMethod": "GET",
            "uri": "/rest/products/search",
            "args": "q=apple",
            "headers": [
                {"name": "Host", "value": "shop.example.internal"},
                {"name": "User-Agent", "value": "Mozilla/5.0"},
            ],
        },
    },
    separators=(",", ":"),
)


@pytest.fixture
def silent_broker():
    """연결은 받지만 확인(ack)은 돌려주지 않는 로컬 가짜 브로커."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    connections = []

    def accept_forever():
        while True:
            try:
                connection, _address = server.accept()
                connections.append(connection)
            except OSError:
                return

    threading.Thread(target=accept_forever, daemon=True).start()
    yield f"127.0.0.1:{server.getsockname()[1]}"

    server.close()
    for connection in connections:
        connection.close()


def test_collect_waf_no_ack_keeps_position(silent_broker, tmp_path, monkeypatch, caplog):
    """브로커 확인이 없으면 aws_waf 체크포인트(및 기존 cloudtrail 체크포인트)를 유지한 채 같은 건을 재전송한다."""
    path = str(tmp_path / "checkpoint.json")
    save_checkpoint(
        path,
        {
            "cloudtrail": {"timestamp": 1000, "event_ids": {"CT-1": 1000}},
            "aws_waf": {"timestamp": 1000, "event_ids": {"WAF-1": 1000}},
        },
    )
    saved_before = open(path, "rb").read()

    sent = []
    sent_topics = []
    real_send_batch = sender.send_batch

    def record_and_send(producer, topic, messages):
        sent_topics.append(topic)
        sent.append(list(messages))
        return real_send_batch(producer, topic, messages)

    monkeypatch.setattr(sender, "send_batch", record_and_send)

    producer = sender.create_producer(silent_broker, 1048576)
    event = {"eventId": "WAF-2", "timestamp": 2000, "message": SAMPLE_WAF_RAW}
    checkpoint = json.loads(saved_before)

    threading.Thread(
        target=send_and_save,
        args=(producer, "logs.raw.waf", "aws_waf", [event], checkpoint, path),
        daemon=True,
    ).start()

    deadline = time.monotonic() + WAIT_LIMIT_SECONDS
    while len(sent) < 3 and time.monotonic() < deadline:
        time.sleep(1)

    # Then: 같은 WAF 건을 logs.raw.waf 토픽으로 재전송함
    assert len(sent) >= 3
    assert all(topic == "logs.raw.waf" for topic in sent_topics)
    assert all(batch == [SAMPLE_WAF_RAW.encode("utf-8")] for batch in sent)

    retries = [r for r in caplog.records if getattr(r, "fields", {}).get("type") == "retry"]
    assert len(retries) == len(sent) - 1

    # Then: 체크포인트 파일(오프셋)이 그대로임
    assert open(path, "rb").read() == saved_before
