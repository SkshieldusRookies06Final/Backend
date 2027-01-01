# G13c-T-001 · G13c-T-002 인수 시험
# 기준: Document docs/stories/G-13c.md 인수조건
#   - test_collect_blocklist_deny_gets_label         (T-001)
#   - test_collect_other_deny_has_no_blocklist_label (T-001)
#   - test_collect_blocklist_lookup_failure_continues (T-002)
# 전제: G-04c와 G-13a가 합쳐진 normalize 흐름이 로컬 NiFi에서 실행 중
#       로컬 Kafka · PostgreSQL · Redis 실행 중

import json
from uuid import uuid4

import pytest
from confluent_kafka import Consumer, Producer
from enrich_support import (
    clear_enrich_cache,
    delete_blocked_ip,
    insert_blocked_ip,
    start_postgres,
    stop_postgres,
)
from normalize_support import (
    DLQ_TOPIC,
    KAFKA,
    NORMALIZED_TOPIC,
    end_offsets,
    read_messages,
)

RAW_TOPIC = "logs.raw.waf"
HOST = "Login-acl"
BLOCKLIST_LABEL = "soc:blocklist"  # collect_blocklist_label
WAF_LABEL = "awswaf:managed:aws:sql-database:SQLi"  # AWS WAF가 붙인 표시

# 문서용 예시 주소. 캐시가 섞이지 않게 서로 다른 주소를 쓴다
BLOCKED_IP = "203.0.113.77"
OTHER_IP = "198.51.100.77"


def make_block_raw(run_id, client_ip):
    """AWS WAF가 막은(BLOCK) 기록 한 건을 만든다."""
    record = {
        "timestamp": 1797552000000,
        "formatVersion": 1,
        "webaclId": (
            "arn:aws:wafv2:ap-northeast-2:123456789012:"
            "regional/webacl/Login-acl/00000000-0000-4000-8000-000000000001"
        ),
        "terminatingRuleId": "test-block-rule",
        "terminatingRuleType": "REGULAR",
        "action": "BLOCK",
        "httpSourceName": "ALB",
        "ruleGroupList": [],
        "nonTerminatingMatchingRules": [],
        "httpRequest": {
            "clientIp": client_ip,
            "country": "KR",
            "headers": [
                {"name": "Host", "value": "shop.example.internal"},
                {"name": "User-Agent", "value": "Mozilla/5.0"},
            ],
            "uri": "/rest/products/search",
            "args": "q=apple",
            "httpVersion": "HTTP/1.1",
            "httpMethod": "GET",
            "requestId": run_id,
        },
        "labels": [{"name": WAF_LABEL}],
    }
    return json.dumps(record, separators=(",", ":")).encode("utf-8")


def normalize_one(client_ip):
    """기록 한 건을 보내고 정규화 이벤트를 돌려준다. 정규화 1건 · DLQ 0건도 함께 본다."""
    run_id = uuid4().hex
    clear_enrich_cache(HOST, client_ip)  # 앞 시험의 캐시가 남지 않게 함
    consumer = Consumer(
        {
            "bootstrap.servers": KAFKA,
            "group.id": f"test-blocklist-{run_id}",
            "enable.auto.commit": False,
            "allow.auto.create.topics": False,
        }
    )
    try:
        # 보내기 전 두 토픽의 끝 위치를 적어 둔다
        dlq_offsets = end_offsets(consumer, DLQ_TOPIC)
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))

        errors = []
        producer = Producer({"bootstrap.servers": KAFKA})
        producer.produce(
            RAW_TOPIC,
            value=make_block_raw(run_id, client_ip),
            on_delivery=lambda error, _message: errors.append(error),
        )
        assert producer.flush(10) == 0, "Kafka의 전송 확인을 받지 못함"
        assert errors == [None], f"Kafka 전송 오류: {errors}"

        messages = read_messages(consumer, run_id, 1)
        assert len(messages) == 1, f"정규화 결과 1건 기대, {len(messages)}건 수신"

        consumer.assign(dlq_offsets)
        assert read_messages(consumer, run_id, 0) == [], "정규화 전 DLQ로 감"
    finally:
        consumer.close()

    event = json.loads(messages[0].value())
    assert event["source_type"] == "aws_waf"
    assert event["src_ip"] == client_ip
    assert event["action"] == "deny"
    return event


@pytest.fixture
def blocked_ip():
    """차단 IP 목록에 BLOCKED_IP를 넣고, 시험이 끝나면 그 행만 지운다."""
    row_id = insert_blocked_ip(BLOCKED_IP)
    yield
    delete_blocked_ip(row_id)


@pytest.fixture
def postgres_down(blocked_ip):
    """차단 목록에 넣은 뒤 PostgreSQL을 끄고, 시험이 끝나면 다시 켠다."""
    try:
        stop_postgres()
        yield
    finally:
        start_postgres()


def test_collect_blocklist_deny_gets_label(blocked_ip):
    """목록에 있는 출발지의 차단 기록에는 표시가 붙고, 원래 표시도 남는다."""
    event = normalize_one(BLOCKED_IP)
    assert event["rule_labels"] == [WAF_LABEL, BLOCKLIST_LABEL]


def test_collect_other_deny_has_no_blocklist_label(blocked_ip):
    """목록에 다른 주소가 있어도, 목록에 없는 출발지에는 표시가 붙지 않는다."""
    event = normalize_one(OTHER_IP)
    assert event["rule_labels"] == [WAF_LABEL]


def test_collect_blocklist_lookup_failure_continues(postgres_down):
    """목록에 있는 출발지라도 조회가 실패하면 표시 없이 정규화를 이어 간다."""
    event = normalize_one(BLOCKED_IP)
    assert event["rule_labels"] == [WAF_LABEL]
