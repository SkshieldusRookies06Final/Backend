import json
import time
import pytest 

from uuid import uuid4
from confluent_kafka import Consumer, Producer, TopicPartition


KAFKA = "localhost:9092"
RAW_TOPIC = "logs.raw.trail"
NORMALIZED_TOPIC = "logs.normalized"

WAIT_LIMIT_SECONDS = 60    # 정규화 결과를 기다리는 최대 시간


# 이번 시험의 원본을 찾을 수 있도록 eventID에 실행마다 다른 값을 넣음
def make_raw_log(run_id, source_ip):
    record = {
        "eventID": run_id,
        "eventName": "ListRoles",
        "eventSource": "iam.amazonaws.com",
        "sourceIPAddress": source_ip,
    }
    return json.dumps(record).encode("utf-8")

# 같은 원본 바이트를 지정한 횟수만큼 보내고 Kafka의 전송 결과를 확인
def send_raw_log(producer, raw, count):
    delivery_errors = []

    # 전송 결과를 받을 때마다 오류를 기록함. 성공하면 error는 None
    def on_delivery(error, _message):
        delivery_errors.append(error)

    for _ in range(count):
        producer.produce(RAW_TOPIC, value=raw, on_delivery=on_delivery)

    pending = producer.flush(10)    # 최대 10초 동안 전송 결과를 기다림. 남은 메시지가 없으면 0을 반환함
    assert pending == 0, f"전송 결과를 받지 못한 메시지 {pending}건"
    assert delivery_errors == [None] * count, f"Kafka 전송 결과: {delivery_errors}"

# 시험 로그를 보내기 전에 정규화 토픽의 각 파티션별 다음 오프셋을 구함
def normalized_end_offsets(consumer):
    topics = consumer.list_topics(topic=NORMALIZED_TOPIC, timeout=5).topics
    topic = topics.get(NORMALIZED_TOPIC)
    # assert 조건 메시지
    assert (topic is not None and topic.error is None and topic.partitions), (
        f"{NORMALIZED_TOPIC} 토픽의 파티션을 조회할 수 없음"
    )

    offsets = []
    for partition in sorted(topic.partitions):
        # n번 파티션을 조회 대상으로 지정
        target = TopicPartition(NORMALIZED_TOPIC, partition)
        # get_watermark_offsets는 읽을 수 있는 (시작 위치, 끝 위치)를 제공, 시작 위치는 필요 없음
        _, next_offset = consumer.get_watermark_offsets(target, timeout=5)
        # n번 파티션의 m번째 offset부터 읽을지 지정
        offsets.append(TopicPartition(NORMALIZED_TOPIC, partition, next_offset))

    return offsets

# 정규화 토픽에서 이번 테스트가 보낸 로그만 찾아 필요한 건수까지 모음
def read_normalized_events(consumer, run_id, count):
    events = []
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS

    while len(events) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

        # 한 번에 최대 1초씩 기다리되 전체 대기 시간을 넘기지 않음
        message = consumer.poll(min(1.0, remaining))
        if message is None:
            continue

        assert message.error() is None, f"Kafka 읽기 오류: {message.error()}"

        event = json.loads(message.value())
        if event.get("source_type") != "cloudtrail":
            continue

        # 원본의 eventID를 확인해 이번 테스트가 보낸 로그만 모음
        original = json.loads(event["raw"])
        if original.get("eventID") == run_id:
            events.append(event)

    assert len(events) == count, f"정규화 결과 {count}건 기대, {len(events)}건 수신"
    return events

# 같은 원본을 두 번 보내면 정규화 결과 두 건의 event_id가 같은지 확인
def test_collect_same_log_twice_has_same_id():
    run_id = uuid4().hex
    raw = make_raw_log(run_id, "192.0.2.10")

    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-normalize-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

    try:
        # 보내기 전에 정규화 토픽의 읽기 시작 위치를 지정
        consumer.assign(normalized_end_offsets(consumer))
        send_raw_log(producer, raw, 2)    # 같은 원본 바이트를 두 번 보냄
        first, second = read_normalized_events(consumer, run_id, 2)

        first_id = first["event_id"]
        second_id = second["event_id"]

        assert first_id not in (None, "")    # 식별자가 있는지 확인
        assert first_id == second_id         # 두 건의 식별자가 같은지 확인

    finally:
        consumer.close()    # 테스트가 실패해도 연결을 닫음

# IP가 아닌 서비스 이름도 정규화된 출발지에 그대로 남는지 확인
def test_collect_non_ip_source_kept_as_string():
    run_id = uuid4().hex
    source = "lambda.amazonaws.com"
    raw = make_raw_log(run_id, source)

    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-normalize-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

    try:
        consumer.assign(normalized_end_offsets(consumer))
        send_raw_log(producer, raw, 1)
        # read_normalized_events()는 한 건을 읽어도 목록으로 반환
        event, = read_normalized_events(consumer, run_id, 1)

        assert event["src_ip"] == source    # 서비스 이름이 그대로 남는지 확인

    finally:
        consumer.close()

    pytest.xfail("정규화 전 DLQ 토픽이 없어 DLQ 0건 조건을 확인할 수 없음")