# G13b-T-001 · G13b-T-002 인수 시험
# 기준: Document docs/stories/G-13b.md 인수조건
#   - test_collect_plain_connection_is_rejected
#   - test_collect_untrusted_cert_is_rejected
#   - test_collect_rejects_unlisted_sender (NLB가 있는 클라우드에서만 돈다)
# 전제: TLS 바깥 리스너가 있는 Kafka와 logs.raw.waf 토픽
#   COLLECT_ENDPOINT : 수집 엔드포인트 주소 (기본값 127.0.0.1:5140). 브로커가 여럿이면 쉼표로 잇는다
#   COLLECT_CA_PATH  : 믿을 인증서 파일 경로 (필수)

import json
import os
import socket
import time
from uuid import uuid4

import pytest
from confluent_kafka import Consumer, KafkaError, Producer, TopicPartition

from collector_agent import sender

ENDPOINT = os.environ.get("COLLECT_ENDPOINT", "127.0.0.1:5140")
RAW_TOPIC = "logs.raw.waf"
BATCH_MAX_BYTES = 1048576
READ_LIMIT_SECONDS = 30
TAIL_COUNT = 1000  # 파티션마다 끝에서 몇 건까지 찾아볼지
CONNECT_LIMIT_SECONDS = 5  # 허용하지 않은 주소에서 연결을 기다리는 시간

# 브로커와 관계없는 인증서(공개 부분만 있음). 이것만 믿으면 브로커를 믿지 않게 된다
UNTRUSTED_CA = """\
-----BEGIN CERTIFICATE-----
MIIBjjCCATWgAwIBAgIUdfIL35Lh9HWbcb8VpHDIvOOTY3swCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRdW50cnVzdGVkLXRlc3QtY2EwIBcNMjYxMjI4MDQ0OTIyWhgP
MjEyNjEyMDQwNDQ5MjJaMBwxGjAYBgNVBAMMEXVudHJ1c3RlZC10ZXN0LWNhMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsQo8pJzJthtOFTn99IyGJ3Z17dv0LgSR
gdOHeCoHTaYxeajMqKEHfF3CMXpSjZvq6Pa9SiX6PXYd9c0D2zZWJaNTMFEwHQYD
VR0OBBYEFBEHh2QnlaH05bLm3HhpNl9MmqRBMB8GA1UdIwQYMBaAFBEHh2QnlaH0
5bLm3HhpNl9MmqRBMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg
egkrFCUGJIyM3Kd5BMx3ri0rr7gqASd3S+zr43VJXrQCICY3h0BLpLFKfSD6GpbB
8wucXW6YK+65XXC6QwYFLM+m
-----END CERTIFICATE-----
"""


@pytest.fixture
def ca_path():
    path = os.environ.get("COLLECT_CA_PATH")
    assert path and os.path.isfile(path), "COLLECT_CA_PATH에 ca.crt 경로를 넣어야 함"
    return path


def make_raw(run_id, kind):
    return json.dumps({"run_id": run_id, "kind": kind}).encode("utf-8")


def send_one(raw, ca_path=None):
    """수집 에이전트의 설정과 보내기 함수로 한 건을 보낸다. (저장 여부, 오류 목록)을 돌려준다."""
    errors = []
    config = sender.producer_config(ENDPOINT, BATCH_MAX_BYTES, ca_path)
    config["error_cb"] = errors.append
    delivered = sender.send_batch(Producer(config), RAW_TOPIC, [raw])
    return delivered, errors


def read_kinds(run_id, ca_path):
    """raw 토픽에 들어간 이번 시험의 메시지 종류를 모두 돌려준다."""
    consumer = Consumer(
        {
            "bootstrap.servers": ENDPOINT,
            "security.protocol": "SSL",
            "ssl.ca.location": ca_path,
            "ssl.endpoint.identification.algorithm": "none",
            "group.id": f"g13b-{run_id}",
            "enable.auto.commit": False,
        }
    )
    kinds = []
    try:
        topic = consumer.list_topics(RAW_TOPIC, timeout=10).topics[RAW_TOPIC]
        assert topic.error is None and topic.partitions, f"{RAW_TOPIC} 토픽이 없음"
        for partition in topic.partitions:
            low, high = consumer.get_watermark_offsets(
                TopicPartition(RAW_TOPIC, partition), timeout=10
            )
            position = max(low, high - TAIL_COUNT)
            if position >= high:
                continue
            consumer.assign([TopicPartition(RAW_TOPIC, partition, position)])
            deadline = time.monotonic() + READ_LIMIT_SECONDS
            while position < high:
                assert time.monotonic() < deadline, "raw 토픽을 끝까지 읽지 못함"
                message = consumer.poll(1.0)
                if message is None:
                    continue
                assert message.error() is None, f"Kafka 읽기 오류: {message.error()}"
                position = message.offset() + 1
                try:
                    body = json.loads(message.value())
                except ValueError:
                    continue
                if isinstance(body, dict) and body.get("run_id") == run_id:
                    kinds.append(body["kind"])
    finally:
        consumer.close()
    return kinds


def assert_only_trusted_arrives(run_id, ca_path):
    """올바른 TLS로는 1건이 들어가고, 거절된 건은 0건인지 함께 본다."""
    delivered, errors = send_one(make_raw(run_id, "trusted"), ca_path)
    assert delivered, f"올바른 TLS로도 보내지 못함(연결 자체의 문제): {errors}"
    assert read_kinds(run_id, ca_path) == ["trusted"]


def test_collect_plain_connection_is_rejected(ca_path):
    """TLS를 쓰지 않으면 raw 토픽에 0건이다."""
    run_id = uuid4().hex
    delivered, _errors = send_one(make_raw(run_id, "plain"))
    assert not delivered, "평문으로 보낸 건이 저장됨"
    assert_only_trusted_arrives(run_id, ca_path)


def test_collect_untrusted_cert_is_rejected(ca_path, tmp_path):
    """브로커 인증서를 믿지 않으면 raw 토픽에 0건이다."""
    untrusted = tmp_path / "untrusted.crt"
    untrusted.write_text(UNTRUSTED_CA, encoding="ascii")

    run_id = uuid4().hex
    delivered, errors = send_one(make_raw(run_id, "untrusted"), str(untrusted))
    assert not delivered, "브로커 인증서를 믿지 않는데 저장됨"
    # 주소가 틀린 것이 아니라 인증서 때문에 멈췄는지 본다
    assert any(
        e.code() == KafkaError._SSL and "certificate verify failed" in e.str() for e in errors
    ), f"인증서 때문에 거절된 것이 아님: {errors}"
    assert_only_trusted_arrives(run_id, ca_path)


def try_connect(address):
    """TCP 연결만 해 보고 결과를 돌려준다. 데이터는 보내지 않는다."""
    host, port = address.rsplit(":", 1)
    try:
        socket.create_connection((host, int(port)), timeout=CONNECT_LIMIT_SECONDS).close()
    except TimeoutError:
        return "timeout"
    except OSError as e:
        return f"{type(e).__name__}: {e}"
    return "connected"


@pytest.mark.skipif(
    "COLLECT_ENDPOINT" not in os.environ,
    reason="로컬에는 NLB가 없음. COLLECT_ENDPOINT에 NLB 주소를 넣고 허용하지 않은 주소에서 돌린다",
)
def test_collect_rejects_unlisted_sender(ca_path):
    """허용하지 않은 주소에서는 연결이 맺어지지 않아 raw 토픽에 0건이다."""
    addresses = [a.strip() for a in ENDPOINT.split(",") if a.strip()]
    results = {address: try_connect(address) for address in addresses}
    # 보안 그룹이 막으면 응답이 없다. 주소를 잘못 적었거나 서버가 거절한 것은 통과로 보지 않는다
    assert set(results.values()) == {"timeout"}, f"보안 그룹에 막힌 것이 아님: {results}"

    # 이 주소에서는 토픽을 읽을 수도 없어, 브로커의 확인(ack)이 없는 것으로 0건을 본다
    delivered, errors = send_one(make_raw(uuid4().hex, "unlisted"), ca_path)
    assert not delivered, f"허용하지 않은 주소에서 보낸 건이 저장됨: {errors}"
