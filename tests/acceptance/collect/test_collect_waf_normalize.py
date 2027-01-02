# G13a-T-002 인수 시험 초안
# 배치 예정 위치: backend/tests/acceptance/collect/test_collect_waf_normalize.py
# 기준:
#   - Document main e6d36ee (G-13a.md 인수조건: test_collect_awswaf_sample_normalizes, test_collect_waf_count_keeps_label)
#   - backend feature/G-04a-collect-cloudtrail (test_collect_normalize.py 패턴 준수)
# 전제: G-04a 병합 + backend/seams/event-schema.json · normalize.json:1304 26필드 동기화 + 로컬 Kafka/NiFi 실행

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from confluent_kafka import Consumer, Producer, TopicPartition
from normalize_support import DLQ_TOPIC, end_offsets, make_raw_log, read_messages

KAFKA = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
RAW_TOPIC = "logs.raw.waf"
NORMALIZED_TOPIC = "logs.normalized"
WAIT_LIMIT_SECONDS = 60

BACKEND_REPO = Path(__file__).resolve().parents[3]
DOCS_REPO = Path(os.environ.get("DOCS_REPO", BACKEND_REPO.parent / "Document"))

WEB_ACL_ARN = (
    "arn:aws:wafv2:ap-northeast-2:123456789012:"
    "regional/webacl/Login-acl/00000000-0000-4000-8000-000000000001"
)
BASE_TS_MS = 1797552000000  # 2026-12-18T00:00:00Z


def make_waf_raw(run_id, index, **overrides):
    req = {
        "clientIp": f"198.51.100.{(index % 200) + 1}",
        "country": "KR",
        "headers": [
            {"name": "Host", "value": "shop.example.internal"},
            {"name": "User-Agent", "value": "Mozilla/5.0"},
        ],
        "uri": "/rest/products/search",
        "args": "q=apple",
        "httpVersion": "HTTP/1.1",
        "httpMethod": "GET",
        "requestId": f"req-{run_id}-{index:04d}",
    }
    req_override = overrides.pop("httpRequest", None)
    if req_override is not None:
        req.update(req_override)

    record = {
        "timestamp": BASE_TS_MS + index * 1000,
        "formatVersion": 1,
        "webaclId": WEB_ACL_ARN,
        "terminatingRuleId": "Default_Action",
        "terminatingRuleType": "REGULAR",
        "action": "ALLOW",
        "httpSourceName": "ALB",
        "ruleGroupList": [],
        "nonTerminatingMatchingRules": [],
        "httpRequest": req,
        "labels": [],
        **overrides,
    }
    return json.dumps(record, separators=(",", ":")).encode("utf-8")


def send_raw_log(producer, raw, count=1):
    errors = []

    def on_delivery(err, _msg):
        errors.append(err)

    for _ in range(count):
        producer.produce(RAW_TOPIC, value=raw, on_delivery=on_delivery)
    pending = producer.flush(10)
    assert pending == 0, f"전송 미확인 메시지 {pending}건"
    assert errors == [None] * count, f"Kafka 전송 오류: {errors}"


def normalized_end_offsets(consumer):
    topic = consumer.list_topics(topic=NORMALIZED_TOPIC, timeout=5).topics.get(NORMALIZED_TOPIC)
    assert topic is not None and topic.error is None and topic.partitions
    offsets = []
    for partition in sorted(topic.partitions):
        _, high = consumer.get_watermark_offsets(TopicPartition(NORMALIZED_TOPIC, partition), timeout=5)
        offsets.append(TopicPartition(NORMALIZED_TOPIC, partition, high))
    return offsets


def read_waf_events(consumer, run_id, count):
    events = []
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS
    prefix = f"req-{run_id}-"

    while len(events) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        msg = consumer.poll(min(1.0, remaining))
        if msg is None:
            continue
        assert msg.error() is None, f"Kafka 읽기 오류: {msg.error()}"
        event = json.loads(msg.value())
        if event.get("source_type") != "aws_waf":
            continue
        original = json.loads(event["raw"])
        req_id = original.get("httpRequest", {}).get("requestId", "")
        if isinstance(req_id, str) and req_id.startswith(prefix):
            events.append(event)

    assert len(events) == count, f"정규화 결과 {count}건 기대, {len(events)}건 수신"
    return events


def check_event_schema(events):
    schema_path = BACKEND_REPO / "seams/event-schema.json"
    result = subprocess.run(
        [
            "node",
            str(DOCS_REPO / "seams/check-events.mjs"),
            str(schema_path),
            "-",
            "--min",
            str(len(events)),
        ],
        input="\n".join(json.dumps(ev) for ev in events),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert result.returncode == 0, result.stdout + result.stderr

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    expected_keys = set(schema["fields"])
    assert len(expected_keys) == 26, f"26필드 스키마 기대, 실제 {len(expected_keys)}필드"
    for ev in events:
        assert set(ev) == expected_keys


def make_100_waf_samples(run_id):
    samples = []
    # 5가지 모양을 20건씩 = 100건 (ALLOW, ALLOW+Count, BLOCK, 헤더 경계, 선택 키 누락)
    for i in range(100):
        kind = i % 5
        ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime((BASE_TS_MS + i * 1000) / 1000))
        if kind == 0:
            raw = make_waf_raw(run_id, i)
            expected = {
                "action": "allow",
                "event_name": "Default_Action",
                "http_method": "GET",
                "url_path": "/rest/products/search",
                "url_query": "q=apple",
                "user_agent": "Mozilla/5.0",
                "http_headers": "host: shop.example.internal\nuser-agent: Mozilla/5.0",
                "rule_labels": None,
                "src_country": None,
                "message": f"GET /rest/products/search · 198.51.100.{i + 1} · Login-acl · allow",
            }
        elif kind == 1:
            raw = make_waf_raw(
                run_id,
                i,
                labels=[{"name": "awswaf:managed:aws:sql-database:SQLi_QueryArguments"}],
                httpRequest={"args": "q=' OR 1=1--"},
            )
            expected = {
                "action": "allow",
                "rule_labels": ["awswaf:managed:aws:sql-database:SQLi_QueryArguments"],
                "url_query": "q=' OR 1=1--",
            }
        elif kind == 2:
            raw = make_waf_raw(
                run_id,
                i,
                action="BLOCK",
                terminatingRuleId="soc-blocklist-ip",
                httpRequest={"clientIp": f"203.0.113.{(i % 200) + 1}", "args": ""},
            )
            expected = {
                "action": "deny",
                "event_name": "soc-blocklist-ip",
                "url_query": None,
                "rule_labels": None,  # soc:blocklist는 G-13c에서 추가
            }
        elif kind == 3:
            # 헤더 소문자 통일, 중복 User-Agent 첫 번째, \r\n -> 공백, Authorization 그대로
            raw = make_waf_raw(
                run_id,
                i,
                action="CHALLENGE",
                httpRequest={
                    "headers": [
                        {"name": "Host", "value": "shop.example.internal"},
                        {"name": "User-Agent", "value": "FirstUA/1.0"},
                        {"name": "user-agent", "value": "SecondUA/2.0"},
                        {"name": "X-Test", "value": "a\r\nb"},
                        {"name": "Authorization", "value": "Bearer dummy-token"},
                    ]
                },
            )
            expected = {
                "action": None,
                "user_agent": "FirstUA/1.0",
                "http_headers": (
                    "host: shop.example.internal\n"
                    "user-agent: FirstUA/1.0\n"
                    "user-agent: SecondUA/2.0\n"
                    "x-test: a  b\n"
                    "authorization: Bearer dummy-token"
                ),
                "message": f"GET /rest/products/search · 198.51.100.{i + 1} · Login-acl · -",
            }
        else:
            raw = make_waf_raw(run_id, i, httpRequest={"headers": [], "args": ""})
            expected = {
                "action": "allow",
                "url_query": None,
                "user_agent": None,
                "http_headers": None,
            }

        expected.update(
            {
                "@timestamp": ts_iso,
                "event_count": 1,
                "source_type": "aws_waf",
                "host": "Login-acl",
                "cloud_account": "123456789012",
                "cloud_region": "ap-northeast-2",
                "user": None,
                "user_type": None,
                "dst_ip": None,
                "dst_port": None,
            }
        )
        samples.append((raw, expected))
    return samples


def _new_consumer(run_id):
    return Consumer(
        {
            "bootstrap.servers": KAFKA,
            "group.id": f"test-waf-normalize-{run_id}",
            "enable.auto.commit": False,
            "allow.auto.create.topics": False,
        }
    )


def test_collect_awswaf_sample_normalizes():
    """G-13a 인수조건: aws_waf 견본 100건 정규화 · 26필드 계약 통과."""
    run_id = uuid4().hex
    samples = make_100_waf_samples(run_id)
    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = _new_consumer(run_id)

    try:
        # 정규화 토픽과 DLQ를 같이 읽어 DLQ로 빠진 것이 없는지도 봄
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC) + end_offsets(consumer, DLQ_TOPIC))
        for raw, _ in samples:
            send_raw_log(producer, raw, 1)
        messages = read_messages(consumer, run_id, len(samples))
    finally:
        consumer.close()

    # 정규화 100건 · DLQ 0건
    assert [m.topic() for m in messages] == [NORMALIZED_TOPIC] * len(samples)
    events = [json.loads(m.value()) for m in messages]

    by_raw = {ev["raw"]: ev for ev in events}
    assert len(by_raw) == len(samples)

    for raw, expected in samples:
        ev = by_raw[raw.decode("utf-8")]
        expected_id = hashlib.sha256(b"aws_waf\n" + raw).hexdigest()
        assert ev["event_id"] == expected_id
        actual = {k: ev.get(k) for k in expected}
        assert actual == expected

    check_event_schema(events)


def test_collect_waf_count_keeps_label():
    """G-13a 인수조건: 세기(Count)로 걸린 ALLOW 견본의 action=allow 및 라벨 유지."""
    run_id = uuid4().hex
    label = "awswaf:managed:aws:core-rule-set:CrossSiteScripting_QueryArguments"
    raw = make_waf_raw(
        run_id,
        0,
        action="ALLOW",
        ruleGroupList=[
            {
                "ruleGroupId": "AWS#AWSManagedRulesCommonRuleSet",
                "terminatingRule": None,
                "nonTerminatingMatchingRules": [{"ruleId": "CrossSiteScripting_QUERYARGUMENTS", "action": "COUNT"}],
            }
        ],
        labels=[{"name": label}],
    )
    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = _new_consumer(run_id)

    try:
        consumer.assign(normalized_end_offsets(consumer))
        send_raw_log(producer, raw, 1)
        (event,) = read_waf_events(consumer, run_id, 1)
    finally:
        consumer.close()

    assert event["source_type"] == "aws_waf"
    assert event["action"] == "allow"
    assert event["rule_labels"] == [label]


# G13a-T-003: 로그 소스는 토픽으로만 정하고, 헤더와 메시지 키는 보지 않는지 확인
def test_collect_topic_sets_source():
    run_id = uuid4().hex
    raw = make_raw_log(run_id, "192.0.2.10")    # CloudTrail 견본 한 건
    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = _new_consumer(run_id)
    delivery_errors = []

    try:
        # 보내기 전에 두 토픽의 끝 위치를 잡아 이번에 생긴 메시지만 읽음
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC) + end_offsets(consumer, DLQ_TOPIC))

        # 헤더와 키에는 일부러 틀린 로그 소스(aws_waf)를 적음
        producer.produce(
            "logs.raw.trail",
            value=raw,
            key="aws_waf",
            headers={"X-Log-Source": "aws_waf"},
            on_delivery=lambda error, _message: delivery_errors.append(error),
        )
        assert producer.flush(10) == 0, "전송 결과를 받지 못함"
        assert delivery_errors == [None], f"Kafka 전송 결과: {delivery_errors}"

        messages = read_messages(consumer, run_id, 1)
    finally:
        consumer.close()    # 시험이 실패해도 연결을 닫음

    # 정규화 1건 · DLQ 0건
    assert [m.topic() for m in messages] == [NORMALIZED_TOPIC]

    # 헤더와 키가 aws_waf여도 토픽대로 cloudtrail이어야 함
    event = json.loads(messages[0].value())
    assert event["source_type"] == "cloudtrail"
    assert event["raw"] == raw.decode("utf-8")


# G13a-T-003: WAF 토픽에 잘못 들어온 본문이 사유와 함께 DLQ로 가는지 확인
def test_collect_wrong_topic_body_goes_to_dlq():
    run_id = uuid4().hex
    cloudtrail = make_raw_log(run_id, "192.0.2.10")    # JSON이지만 WAF 필수값(timestamp)이 없음
    not_json = f"this is not json {run_id}".encode("utf-8")
    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = _new_consumer(run_id)

    try:
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC) + end_offsets(consumer, DLQ_TOPIC))

        # send_raw_log는 logs.raw.waf로 보내고 브로커의 확인까지 검사함
        send_raw_log(producer, cloudtrail, 1)
        send_raw_log(producer, not_json, 1)

        messages = read_messages(consumer, run_id, 2)
    finally:
        consumer.close()

    # 정규화 0건 · DLQ 2건
    assert [m.topic() for m in messages] == [DLQ_TOPIC] * 2

    # 도착 순서와 상관없이 원본으로 짝을 찾아 값 전체를 비교함
    results = {}
    for m in messages:
        body = json.loads(m.value())
        results[body["original"]] = body
        assert m.key() == b"aws_waf"    # 메시지 키는 읽은 토픽의 로그 소스 값

    assert results == {
        cloudtrail.decode("utf-8"): {
            "stage": "normalize",
            "reason": "MISSING_REQUIRED",
            "original": cloudtrail.decode("utf-8"),
        },
        not_json.decode("utf-8"): {
            "stage": "normalize",
            "reason": "PARSE_ERROR",
            "original": not_json.decode("utf-8"),
        },
    }
