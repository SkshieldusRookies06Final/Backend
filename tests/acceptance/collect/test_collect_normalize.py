import json
import time 
import os
import subprocess

from pathlib import Path
from uuid import uuid4
from confluent_kafka import Consumer, Producer, TopicPartition


KAFKA = "localhost:9092"
RAW_TOPIC = "logs.raw.trail"
DLQ_TOPIC = "logs.dlq.pre-normalize"
NORMALIZED_TOPIC = "logs.normalized"

WAIT_LIMIT_SECONDS = 60    # 정규화 결과를 기다리는 최대 시간

BACKEND_REPO = Path(__file__).resolve().parents[3]
DOCS_REPO = Path(os.environ.get("DOCS_REPO", BACKEND_REPO.parent / "document"))    # 문서 레포 위치


# 이번 시험의 원본을 찾을 수 있도록 eventID에 실행마다 다른 값을 넣음
def make_raw_log(run_id, source_ip):
    record = {
        "eventID": run_id,
        "eventTime": "2026-12-17T00:00:00Z",
        "eventName": "ListRoles",
        "eventSource": "iam.amazonaws.com",
        "sourceIPAddress": source_ip,
    }
    return json.dumps(record).encode("utf-8")

# 기록 모양 다섯 가지를 20건씩 만들고, 명세대로 나와야 할 값을 같이 적어 둠
def make_cloudtrail_samples(run_id):
    arn = "arn:aws:iam::123456789012:user/kim"
    role = "arn:aws:sts::123456789012:assumed-role/app/i-0abc"

    # (원본에서 달라지는 부분, 정규화 결과에서 확인할 값)
    shapes = [
        # IAM 사용자의 성공한 호출
        ({"eventName": "ListRoles", "eventSource": "iam.amazonaws.com",
          "sourceIPAddress": "192.0.2.10",
          "userIdentity": {"type": "IAMUser", "arn": arn, "accountId": "123456789012", "userName": "kim"}},
         {"user": arn, "user_type": "IAMUser", "cloud_account": "123456789012", "action": "success",
          "message": f"ListRoles · {arn} · 192.0.2.10 · success"}),
        # errorCode 없이 실패한 콘솔 로그인. arn이 없어 userName을 씀
        ({"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
          "sourceIPAddress": "203.0.113.7", "errorMessage": "Failed authentication",
          "responseElements": {"ConsoleLogin": "Failure"},
          "userIdentity": {"type": "IAMUser", "accountId": "123456789012", "userName": "kim"}},
         {"user": "kim", "user_type": "IAMUser", "cloud_account": "123456789012", "action": "failure",
          "message": "ConsoleLogin · kim · 203.0.113.7 · failure"}),
        # AWS 서비스가 스스로 한 일. arn과 계정이 없고 invokedBy만 있음
        ({"eventName": "AssumeRole", "eventSource": "sts.amazonaws.com",
          "sourceIPAddress": "ec2.amazonaws.com",
          "userIdentity": {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}},
         {"user": "ec2.amazonaws.com", "user_type": "AWSService", "cloud_account": None, "action": "success",
          "message": "AssumeRole · ec2.amazonaws.com · ec2.amazonaws.com · success"}),
        # 권한이 없어 실패한 호출. 오류 코드가 message의 괄호에 들어감
        ({"eventName": "RunInstances", "eventSource": "ec2.amazonaws.com",
          "sourceIPAddress": "198.51.100.20", "errorCode": "AccessDenied",
          "userIdentity": {"type": "AssumedRole", "arn": role, "accountId": "123456789012"}},
         {"user": role, "user_type": "AssumedRole", "cloud_account": "123456789012", "action": "failure",
          "message": f"RunInstances · {role} · 198.51.100.20 · failure(AccessDenied)"}),
        # 익명 접근. 계정이 숫자 12자리가 아니라 비움
        ({"eventName": "GetObject", "eventSource": "s3.amazonaws.com",
          "sourceIPAddress": "192.0.2.30",
          "userIdentity": {"type": "AWSAccount", "principalId": "anonymous", "accountId": "ANONYMOUS_PRINCIPAL"}},
         {"user": "anonymous", "user_type": "AWSAccount", "cloud_account": None, "action": "success",
          "message": "GetObject · anonymous · 192.0.2.30 · success"}),
    ]

    samples = []
    for number in range(100):
        shape, checks = shapes[number % len(shapes)]
        event_time = f"2026-12-17T00:{number // 60:02d}:{number % 60:02d}Z"    # 건마다 시각을 다르게 함
        record = {"eventID": run_id, "eventTime": event_time, "awsRegion": "ap-northeast-2", **shape}
        raw = json.dumps(record).encode("utf-8")

        expected = {
            **checks,
            "@timestamp": event_time,
            "event_count": 1,
            "source_type": "cloudtrail",
            "host": record["eventSource"],
            "event_name": record["eventName"],
            "src_ip": record["sourceIPAddress"],
            "cloud_region": "ap-northeast-2",
        }
        samples.append((raw, expected))

    return samples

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

# 시험 로그를 보내기 전에 토픽의 각 파티션별 다음 오프셋을 구함
def end_offsets(consumer, topic_name):
    topics = consumer.list_topics(topic=topic_name, timeout=5).topics
    topic = topics.get(topic_name)

    # 토픽이 없거나 파티션이 없으면 시험을 멈춤
    assert topic is not None, f"{topic_name} 토픽이 없음"
    assert topic.error is None, f"조회 오류: {topic.error}"
    assert topic.partitions, f"{topic_name} 파티션이 없음"

    offsets = []
    for partition in sorted(topic.partitions):
        # n번 파티션을 조회 대상으로 지정
        target = TopicPartition(topic_name, partition)
        # get_watermark_offsets는 읽을 수 있는 (시작 위치, 끝 위치)를 제공, 시작 위치는 필요 없음
        _, next_offset = consumer.get_watermark_offsets(target, timeout=5)
        # n번 파티션의 m번째 offset부터 읽을지 지정
        offsets.append(TopicPartition(topic_name, partition, next_offset))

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

# 이번 테스트가 보낸 로그의 결과를 토픽과 상관없이 모음
def read_messages(consumer, run_id, count):
    messages = []
    empty_polls = 0    # 연속으로 읽은 것이 없는 횟수
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS

    while time.monotonic() < deadline:
        # 다 모은 뒤에도 약 5초 더 읽어 남는 것이 없는지 확인
        if len(messages) >= count and empty_polls >= 5:
            break

        # 최대 1초 기다려서 메시지를 가져옴
        message = consumer.poll(1.0)
        if message is None:
            empty_polls += 1
            continue

        error = message.error()
        assert error is None, f"Kafka 읽기 오류: {error}"
        empty_polls = 0    # 읽은 것이 있으면 0부터 다시 셈

        # 깨진 원본은 JSON으로 읽을 수 없어 글자로 찾음
        if run_id.encode("utf-8") in message.value():
            messages.append(message)

    return messages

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

# 보안 그룹에 인바운드를 더한 기록의 원본을 만듦. 요청 값만 바꿔 넣음
def make_sg_ingress_log(run_id, request_parameters):
    record = {
        "eventID": run_id,
        "eventTime": "2026-12-17T00:00:00Z",
        "eventName": "AuthorizeSecurityGroupIngress",
        "eventSource": "ec2.amazonaws.com",
        "awsRegion": "ap-northeast-2",
        "sourceIPAddress": "192.0.2.10",
        "requestParameters": request_parameters,
    }
    return json.dumps(record).encode("utf-8")

# 보안 그룹에서 연 포트가 정규화 결과의 dst_port에 들어가는지 확인
def test_collect_sg_ingress_port_is_extracted():
    run_id = uuid4().hex

    # (원본, dst_port에 나와야 할 값)
    samples = [
        # 지금 호출 방식. 규칙이 ipPermissions.items에 들어 있음
        (make_sg_ingress_log(run_id, {"ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22},
            {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443},
        ]}}), [22, 443]),
        # 옛 호출 방식. 포트가 requestParameters 바로 아래에 있음
        (make_sg_ingress_log(run_id, {
            "ipPermissions": {}, "ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
        }), [22]),
        # 모든 프로토콜을 연 기록. 포트가 없어 null로 남음
        (make_sg_ingress_log(run_id, {"ipPermissions": {"items": [
            {"ipProtocol": "-1"},
        ]}}), None),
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

    