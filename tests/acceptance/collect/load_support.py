import json
import os
import time
from uuid import uuid4

import requests
from confluent_kafka import Producer

ES_URL = os.environ.get("ES_URL", "http://127.0.0.1:9200")
KAFKA = "localhost:9092"
NORMALIZED_TOPIC = "logs.normalized"

WAIT_LIMIT_SECONDS = 30    # 저장되기를 기다리는 최대 시간

# 정규화를 마친 이벤트 제작
def make_event(timestamp):
    return {
        "event_id": uuid4().hex,
        "@timestamp": timestamp,
        "ingested_at": "2026-12-03T16:00:00Z",
        "source_type": "cloudtrail",
        "host": "ec2.amazonaws.com",
        "raw": "{}",
    }

# 정규화 토픽에 이벤트 전송
def send(event):
    producer = Producer({"bootstrap.servers": KAFKA})
    producer.produce(NORMALIZED_TOPIC, json.dumps(event).encode("utf-8"))
    assert producer.flush(10) == 0    # 0이면 보내지 못하고 남은 메시지가 없음

# events-* 색인 전체에서 event_id가 같은 문서 목록을 반환
# 문서 한 건의 구조:
#   _index: 저장된 색인 이름
#   _id: 문서 ID
#   _source: 저장된 이벤트 본문
def find_documents(event):
    # 방금 저장한 문서도 검색되도록 새로 고침
    requests.post(f"{ES_URL}/events-*/_refresh", timeout=10).raise_for_status()
    response = requests.get(
        f"{ES_URL}/events-*/_search",
        json={"query": {"term": {"event_id": event["event_id"]}}},
        timeout=10,
    )
    response.raise_for_status()
    # 바깥 hits는 검색 결과 전체, 안쪽 hits는 찾은 문서 목록
    return response.json()["hits"]["hits"]

# 이벤트가 Elasticsearch에 저장될 때까지 반복 조회하고, 조회된 문서 목록을 반환
# 제한 시간 안에 저장되지 않으면 AssertionError 발생
def wait_until_loaded(event):
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS    # 조회를 끝낼 시각

    while time.monotonic() < deadline:
        documents = find_documents(event)    # event_id가 같은 문서 조회
        # 본문 전체가 이벤트와 같은 문서가 하나라도 있으면 반환
        if any(document["_source"] == event for document in documents):
            return documents
        time.sleep(0.5)    # 0.5초 간격으로 다시 조회

    raise AssertionError(f"{WAIT_LIMIT_SECONDS}초 안에 저장되지 않음")

# event_id가 같은 문서를 모두 삭제
def delete_documents(event):
    for document in find_documents(event):
        requests.delete(
            f"{ES_URL}/{document['_index']}/_doc/{document['_id']}", timeout=10
        ).raise_for_status()