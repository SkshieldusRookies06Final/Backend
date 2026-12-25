import pytest

from uuid import uuid4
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
    make_raw_log,
    read_messages,
    read_normalized_events,
    send_raw_log,
)

HOST = "iam.amazonaws.com"  # make_raw_log가 넣는 host
SOURCE_IP = "8.8.8.8"   # GeoIP 테이블에서 US인 주소

# 출발지를 차단 IP로 넣고, 시험이 끝나면 삭제
@pytest.fixture
def blocked_ip():
    row_id = insert_blocked_ip(SOURCE_IP)
    yield    # 여기서 시험이 실행됨
    delete_blocked_ip(row_id)

# CloudTrail 로그에 자산과 국가만 붙는지 확인
def test_normalize_enriches_asset_geo_blocklist(blocked_ip):
    run_id = uuid4().hex
    raw = make_raw_log(run_id, SOURCE_IP)
    clear_enrich_cache(HOST, SOURCE_IP)    # 빈 캐시에서 시작

    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-normalize-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

    try:
        # 보내기 전 DLQ의 끝 위치를 적어 둠
        dlq_offsets = end_offsets(consumer, DLQ_TOPIC)

        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))
        send_raw_log(producer, raw, 1)
        event, = read_normalized_events(consumer, run_id, 1)

        # 정상 로그이므로 DLQ에는 한 건도 없어야 함
        consumer.assign(dlq_offsets)
        assert read_messages(consumer, run_id, 0) == []

    finally:
        consumer.close()

    # 로컬 DB에 들어 있는 자산과 국가가 붙음
    assert event["asset_name"] == "IAM"
    assert event["asset_criticality"] == "high"
    assert event["src_country"] == "US"

    # 차단 IP여도 CloudTrail 로그에는 표시를 붙이지 않음
    assert event["rule_labels"] is None

# PostgreSQL을 끄고, 시험이 끝나면 다시 켬
@pytest.fixture
def postgres_down():
    try:
        stop_postgres()
        yield    # 여기서 시험이 실행됨
    finally:
        start_postgres()

# PostgreSQL이 꺼져도 값만 비우고 정규화를 이어 가는지 확인
def test_normalize_lookup_failure_leaves_fields_blank(postgres_down):
    run_id = uuid4().hex
    raw = make_raw_log(run_id, SOURCE_IP)
    clear_enrich_cache(HOST, SOURCE_IP)    # 빈 캐시에서 시작

    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-normalize-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

    try:
        # 보내기 전 DLQ의 끝 위치를 적어 둠
        dlq_offsets = end_offsets(consumer, DLQ_TOPIC)

        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))
        send_raw_log(producer, raw, 1)
        # DB가 꺼져 있어도 정규화 결과 한 건이 나와야 함
        event, = read_normalized_events(consumer, run_id, 1)

        # 조회 실패는 DLQ로 보내지 않음
        consumer.assign(dlq_offsets)
        assert read_messages(consumer, run_id, 0) == []

    finally:
        consumer.close()

    # DB에서 찾는 값만 비어 있음
    assert event["asset_name"] is None
    assert event["asset_criticality"] is None
    assert event["src_country"] is None