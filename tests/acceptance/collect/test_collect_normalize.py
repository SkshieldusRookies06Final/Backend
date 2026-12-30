import json
import os
import subprocess

from pathlib import Path
from uuid import uuid4
from confluent_kafka import Consumer, Producer
from normalize_support import (
    DLQ_TOPIC,
    KAFKA,
    NORMALIZED_TOPIC,
    end_offsets,
    make_cloudtrail_samples,
    make_raw_log,
    make_sg_ingress_log,
    read_messages,
    read_normalized_events,
    send_raw_log,
)


BACKEND_REPO = Path(__file__).resolve().parents[3]
DOCS_REPO = Path(os.environ.get("DOCS_REPO", BACKEND_REPO.parent / "document"))    # 문서 레포 위치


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
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))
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
        # 보내기 전 DLQ의 끝 위치를 적어 둠
        dlq_offsets = end_offsets(consumer, DLQ_TOPIC)

        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))
        send_raw_log(producer, raw, 1)
        # read_normalized_events()는 한 건을 읽어도 목록으로 반환
        event, = read_normalized_events(consumer, run_id, 1)

        # 정상 로그이므로 DLQ에는 한 건도 없어야 함
        consumer.assign(dlq_offsets)
        assert read_messages(consumer, run_id, 0) == []

        assert event["src_ip"] == source    # 서비스 이름이 그대로 남는지 확인

    finally:
        consumer.close()

# 정규화 결과를 문서 레포의 공통 검사(check-events.mjs)로 확인
def check_event_schema(events):
    # cmd에서 node check-events.mjs...를 치는 것과 동일
    result = subprocess.run(
        ["node", str(DOCS_REPO / "seams/check-events.mjs"),
         str(BACKEND_REPO / "seams/event-schema.json"), "-", "--min", str(len(events))],
        input="\n".join(json.dumps(event) for event in events),    # 한 줄에 이벤트 하나
        capture_output=True, text=True, encoding="utf-8",
    )
    assert result.returncode == 0, result.stdout + result.stderr

    # 값이 없는 필드도 빠지지 않고 null로 나오는지 확인
    schema = json.loads((BACKEND_REPO / "seams/event-schema.json").read_text(encoding="utf-8"))
    for event in events:
        assert set(event) == set(schema["fields"])    # 필드 이름 26개가 스키마와 같은지 비교

# CloudTrail 견본 100건이 명세의 필드 규칙대로 정규화되고 공통 검사를 통과하는지 확인
def test_collect_cloudtrail_sample_normalizes():
    run_id = uuid4().hex
    samples = make_cloudtrail_samples(run_id)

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
        for raw, _ in samples:  # sample에서 raw만 사용 예정
            send_raw_log(producer, raw, 1)

        # eventId가 이번 run_id인 결과를 100건 모음
        events = read_normalized_events(consumer, run_id, len(samples))

        # 정상 로그이므로 DLQ에는 한 건도 없어야 함
        consumer.assign(dlq_offsets)
        assert read_messages(consumer, run_id, 0) == []

    finally:
        consumer.close()

    # 나온 순서와 상관없이 원본으로 짝을 찾음
    events_by_raw = {event["raw"]: event for event in events}
    assert len(events_by_raw) == len(samples)    # 빠지거나 겹친 원본이 없는지 확인

    for raw, expected in samples:
        event = events_by_raw[raw.decode("utf-8")]
        actual = {field: event.get(field) for field in expected}
        assert actual == expected    # 명세대로 나와야 할 값과 비교

    check_event_schema(events)

# 보안 그룹에서 연 포트가 정규화 결과의 dst_port에 들어가는지 확인
def test_collect_sg_ingress_port_is_extracted():
    run_id = uuid4().hex

    # (원본, dst_port에 나와야 할 값)
    samples = [
        # 지금 호출 방식. 규칙이 ipPermissions.items에 들어 있음
        (make_sg_ingress_log(run_id, {"ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443},
            {"ipProtocol": "tcp", "fromPort": 20, "toPort": 25},
        ]}}), [{"gte": 443, "lte": 443}, {"gte": 20, "lte": 25}]),
        # 옛 호출 방식. 포트가 requestParameters 바로 아래에 있음
        (make_sg_ingress_log(run_id, {
            "ipPermissions": {}, "ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
        }), [{"gte": 22, "lte": 22}]),
        # 모든 프로토콜을 연 기록. 원본에 포트가 없어도 전체 범위가 들어감
        (make_sg_ingress_log(run_id, {"ipPermissions": {"items": [
            {"ipProtocol": "-1"},
        ]}}), [{"gte": 0, "lte": 65535}]),
    ]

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

        # 보내기 전에 정규화 토픽의 읽기 시작 위치를 지정
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))
        for raw, _ in samples:    # 보낼 때는 원본만 사용
            send_raw_log(producer, raw, 1)

        events = read_normalized_events(consumer, run_id, len(samples))

        # 정상 로그이므로 DLQ에는 한 건도 없어야 함
        consumer.assign(dlq_offsets)
        assert read_messages(consumer, run_id, 0) == []
        
    finally:
        consumer.close()    # 테스트가 실패해도 연결을 닫음

    # 나온 순서와 상관없이 원본으로 짝을 찾음
    events_by_raw = {event["raw"]: event for event in events}

    for raw, expected_ports in samples:
        assert events_by_raw[raw.decode("utf-8")]["dst_port"] == expected_ports

    check_event_schema(events)    # 필드 26개와 공통 검사도 같이 확인

# 깨진 로그는 DLQ로, 뒤의 정상 로그는 정규화 토픽으로 가는지 확인
def test_collect_broken_json_goes_to_dlq():
    run_id = uuid4().hex
    normal = make_raw_log(run_id, "192.0.2.10")
    # 닫는 중괄호를 빼서 읽을 수 없는 JSON으로 만듦
    broken = normal[:-1]

    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-normalize-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

    try:
        # 보내기 전에 두 토픽의 읽기 시작 위치를 지정
        consumer.assign(
            end_offsets(consumer, DLQ_TOPIC)
            + end_offsets(consumer, NORMALIZED_TOPIC)
        )

        # 깨진 로그를 먼저, 정상 로그를 뒤에 보냄
        send_raw_log(producer, broken, 1)
        send_raw_log(producer, normal, 1)

        # 두 토픽에서 이번 시험의 결과를 모음
        messages = read_messages(consumer, run_id, 2)
    finally:
        consumer.close()    # 테스트가 실패해도 연결을 닫음

    # 모은 메시지를 토픽별로 분리
    dlq = [m for m in messages if m.topic() == DLQ_TOPIC]
    normalized = [
        m for m in messages if m.topic() == NORMALIZED_TOPIC
    ]
    # 각각 1건인지 확인
    assert len(dlq) == 1, f"DLQ {len(dlq)}건"
    assert len(normalized) == 1, f"정규화 {len(normalized)}건"

    # DLQ 메시지는 세 필드뿐이고 원본이 그대로여야 함
    assert json.loads(dlq[0].value()) == {
        "stage": "normalize",
        "reason": "PARSE_ERROR",
        "original": broken.decode("utf-8"),
    }
    assert dlq[0].key() == b"cloudtrail"    # 로그 소스 값
    assert not dlq[0].headers()    # 헤더는 두지 않음

    # 정규화 토픽에는 뒤에 보낸 정상 로그가 있어야 함
    event = json.loads(normalized[0].value())
    assert event["raw"] == normal.decode("utf-8")

# 로그를 모두 보내고, 전부 같은 사유로 DLQ에 가는지 확인
# raws: 보낼 원본 목록, reason: DLQ에 적혀야 할 사유
def check_all_go_to_dlq(run_id, raws, reason):
    producer = Producer({"bootstrap.servers": KAFKA})
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-normalize-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

    try:
        # 보내기 전에 두 토픽의 읽기 시작 위치를 지정
        consumer.assign(
            end_offsets(consumer, DLQ_TOPIC)
            + end_offsets(consumer, NORMALIZED_TOPIC)
        )
        for raw in raws:
            send_raw_log(producer, raw, 1)
        messages = read_messages(consumer, run_id, len(raws))
    finally:
        consumer.close()    # 테스트가 실패해도 연결을 닫음

    # 정규화 토픽에는 한 건도 없어야 함
    topics = [m.topic() for m in messages]
    assert topics == [DLQ_TOPIC] * len(raws), topics

    # 도착 순서와 상관없이 원본으로 짝을 찾음
    results = {}
    for m in messages:
        dlq = json.loads(m.value())
        results[dlq["original"]] = dlq["reason"]

    # 보낸 원본마다 기대한 사유가 적혀 있어야 함
    assert results == {
        raw.decode("utf-8"): reason for raw in raws
    }

# 필수값이 없는 로그가 MISSING_REQUIRED로 DLQ에 가는지 확인
def test_collect_missing_required_goes_to_dlq():
    run_id = uuid4().hex
    normal = json.loads(make_raw_log(run_id, "192.0.2.10"))

    # 정상 로그에서 필수값을 하나씩 뺌
    no_time = {**normal}
    del no_time["eventTime"]
    no_source = {**normal}
    del no_source["eventSource"]

    # S3 파일 모양의 묶음으로, eventTime이 없음
    records = {"Records": [normal]}

    raws = [json.dumps(log).encode("utf-8") for log in (no_time, no_source, records)]
    check_all_go_to_dlq(run_id, raws, "MISSING_REQUIRED")

# 시각 형식이 틀린 로그가 INVALID_VALUE로 DLQ에 가는지 확인
def test_collect_invalid_value_goes_to_dlq():
    run_id = uuid4().hex
    normal = json.loads(make_raw_log(run_id, "192.0.2.10"))

    # 시각이 아닌 글자와, 날짜만 있는 값
    times = ["not-a-time", "2026-12-17"]

    # 정상 로그에서 eventTime만 바꿈
    raws = [json.dumps({**normal, "eventTime": value}).encode("utf-8") for value in times]
    check_all_go_to_dlq(run_id, raws, "INVALID_VALUE")