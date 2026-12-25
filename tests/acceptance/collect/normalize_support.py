import json
import time

from confluent_kafka import TopicPartition


KAFKA = "localhost:9092"
RAW_TOPIC = "logs.raw.trail"
DLQ_TOPIC = "logs.dlq.pre-normalize"
NORMALIZED_TOPIC = "logs.normalized"

WAIT_LIMIT_SECONDS = 60    # 정규화 결과를 기다리는 최대 시간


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
