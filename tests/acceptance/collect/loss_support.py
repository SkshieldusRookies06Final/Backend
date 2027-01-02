import hashlib
import json
import requests
import time

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from confluent_kafka import Producer, Consumer

from load_support import KAFKA, ES_URL

RAW_TOPIC = "logs.raw.trail"
PRE_NORMALIZE_DLQ = "logs.dlq.pre-normalize"
POST_NORMALIZE_DLQ = "logs.dlq.post-normalize"
RECONCILE_LIMIT_SECONDS = 60    # 대조를 되풀이하는 최대 시간

# 서로 다른 CloudTrail 원본을 count건 만들어 반환
# 앞의 broken_count건은 필수값인 eventTime이 없는 원본
def make_samples(count, broken_count):
    now = datetime.now(timezone.utc)
    samples = []
    for number in range(count):
        record = {
            "eventID": uuid4().hex,    # 원본마다 다른 값
            "eventName": "ListRoles",
            "eventSource": "iam.amazonaws.com",
            "sourceIPAddress": "192.0.2.10",
        }
        if number >= broken_count:
            event_time = now - timedelta(seconds=number)
            record["eventTime"] = event_time.strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        samples.append(json.dumps(record).encode("utf-8"))
    return samples

# source_type + 줄바꿈 + 원본 바이트의 SHA-256을 16진수로 반환
def compute_event_id(source_type, raw):
    data = source_type.encode("utf-8") + b"\n" + raw
    return hashlib.sha256(data).hexdigest()

# 원본을 모두 raw 토픽에 전송
def send_samples(samples):
    producer = Producer({"bootstrap.servers": KAFKA})   # Kafka로 메시지를 보내는 객체
    for raw in samples:
        producer.produce(RAW_TOPIC, raw)
    # 30초 뒤에도 전송 대기 중인 메시지가 0건인지 확인
    assert producer.flush(30) == 0

# event_ids 가운데 Elasticsearch에 저장된 로그의 event_id들을 반환
def find_stored_ids(event_ids):
    response = requests.get(
        f"{ES_URL}/events-*/_search",
        json={
            "query": {"ids": {"values": list(event_ids)}},
            "size": len(event_ids),
            "_source": False,    # 저장된 로그 내용(_source)은 빼고 문서 ID만 받음
        },
        timeout=10,
    )
    
    # 503: 색인이 막 만들어져 아직 조회할 수 없는 상태
    # 찾은 것이 없다고 보고 reconcile이 다시 조회하게 함
    if response.status_code == 503:
        return set()
    
    response.raise_for_status()
    documents = response.json()["hits"]["hits"]
    return {document["_id"] for document in documents}  # 찾은 문서 id의 집합으로 반환

# DLQ 메시지에 담긴 원본 로그로 event_id를 계산해 반환
# 적재 실패가 아니거나 읽을 수 없는 메시지는 None 반환
def get_dlq_event_id(topic, value):
    message = json.loads(value)

    # 정규화 전 DLQ: original이 원본 로그
    if topic == PRE_NORMALIZE_DLQ:
        raw = message["original"].encode("utf-8")
        return compute_event_id("cloudtrail", raw)

    # 정규화 후 DLQ: 적재 실패(INDEX_REJECTED)만 계산
    if message["reason"] != "INDEX_REJECTED":
        return None

    # original이 정규화 이벤트이므로 그 안의 raw가 원본 로그
    try:
        event = json.loads(message["original"])
    except json.JSONDecodeError:
        # 읽을 수 없는 메시지는 원본 로그를 알 수 없음
        return None
    raw = event["raw"].encode("utf-8")
    return compute_event_id(event["source_type"], raw)

# event_ids를 모두 찾거나 제한 시간이 지날 때까지 대조
# 찾은 곳별 event_id와, 어디에도 없는 event_id를 반환
def reconcile(event_ids):
    # DLQ 토픽마다 찾은 event_id를 모으는 집합
    dlq_ids = {
        PRE_NORMALIZE_DLQ: set(),
        POST_NORMALIZE_DLQ: set(),
    }

    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-loss-{uuid4().hex}",
        "auto.offset.reset": "earliest",
        "enable.auto.commit": False,    # 읽은 위치를 Kafka에 저장하지 않음
    })
    deadline = time.monotonic() + RECONCILE_LIMIT_SECONDS

    try:
        consumer.subscribe(list(dlq_ids))
        while True:
            # DLQ 메시지를 최대 500건, 1초까지 기다려 읽음
            messages = consumer.consume(500, timeout=1.0)
            for message in messages:
                # 읽을 때 error가 발생하면 error를 보여주고 시험 실패 
                assert message.error() is None, message.error()
                topic = message.topic()
                event_id = get_dlq_event_id(
                    topic, message.value()
                )
                # 이번 시험에서 보낸 로그만 모음
                if event_id in event_ids:
                    dlq_ids[topic].add(event_id)

            stored = find_stored_ids(event_ids)
            # 보낸 것에서 찾은 것을 모두 제외
            missing = (
                event_ids
                - stored
                - dlq_ids[PRE_NORMALIZE_DLQ]
                - dlq_ids[POST_NORMALIZE_DLQ]
            )
            if not missing or (time.monotonic() >= deadline):
                break
    finally:
        consumer.close()

    return {
        "stored": stored,
        "pre_dlq": dlq_ids[PRE_NORMALIZE_DLQ],
        "post_dlq": dlq_ids[POST_NORMALIZE_DLQ],
        "missing": missing,
    }

# event_ids와 문서 ID가 같은 로그를 Elasticsearch에서 모두 삭제
def delete_stored(event_ids):
    # 방금 저장된 로그도 삭제 대상으로 찾도록 새로 고침
    requests.post(
        f"{ES_URL}/events-*/_refresh", timeout=10
    ).raise_for_status()
    # 실제로 삭제
    requests.post(
        f"{ES_URL}/events-*/_delete_by_query",
        json={
            "query": {"ids": {"values": list(event_ids)}}
        },
        timeout=30,
    ).raise_for_status()