import json
import pytest
import boto3
import uuid
import time
import subprocess
import sys

from confluent_kafka import Consumer
from collector_agent.__main__ import POLL_SECONDS    # 에이전트의 조회 주기(5초)

LOCALSTACK_URL = "http://localhost:4566"    # 시험은 LocalStack에만 접속
KAFKA = "localhost:9092"
LOG_GROUP = "soc-cloudtrail"
TOPIC = "logs.raw.trail"
SAMPLE_COUNT = 5
WAIT_LIMIT_SECONDS = 60    # 에이전트가 보낼 때까지 기다리는 최대 시간(넘으면 실패)

# cloudtrail 견본 한 건(CloudTrail 원본 한 줄 모양), run_id로 이번 실행의 견본만 골라낼 수 있음
def sample_message(run_id, n):
    return json.dumps({
        "eventVersion": "1.08",
        "eventID": f"{run_id}-{n}",
        "eventTime": "2026-12-16T00:00:00Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "sourceIPAddress": "203.0.113.10",
    })

# LocalStack 로그 그룹을 새로 만들고 견본 5건을 넣음 -> 넣은 원본(바이트) 리스트를 돌려줌
@pytest.fixture
def log_group():
    logs = boto3.client(
        "logs",
        endpoint_url=LOCALSTACK_URL,
        region_name="ap-northeast-2",
        aws_access_key_id="test",    # LocalStack용 가짜 키 -> 내 PC의 AWS 설정을 읽지 않음
        aws_secret_access_key="test",
    )

    # 지난 실행의 견본이 섞이지 않게 지우고 다시 만듦
    try:
        logs.delete_log_group(logGroupName=LOG_GROUP)
    except logs.exceptions.ResourceNotFoundException:    # 처음이면 없음
        pass
    logs.create_log_group(logGroupName=LOG_GROUP)
    logs.create_log_stream(logGroupName=LOG_GROUP, logStreamName="sample")

    run_id = uuid.uuid4().hex    # 이번 실행 번호
    now = int(time.time() * 1000)    # ms 단위 현재 시각
    messages = [sample_message(run_id, n) for n in range(SAMPLE_COUNT)] # 샘플 메시지 5번 생성
    logs.put_log_events(
        logGroupName=LOG_GROUP,
        logStreamName="sample",
        logEvents=[{"timestamp": now + n, "message": m} for n, m in enumerate(messages)],    # 시각은 오름차순이어야 함
    )
    # 실행 번호와 넣은 원본을 넘기고, 시험이 끝날 때까지 멈춤
    yield run_id, [m.encode() for m in messages]

# 시험용 설정 파일 작성
def write_config(tmp_path):
    checkpoint_path = tmp_path / "checkpoint.json"
    config_path = tmp_path / "config.toml"

    # 임시 config 파일 작성
    config_path.write_text(f'''env = "local"
checkpoint_path = "{checkpoint_path.as_posix()}"

[kafka]
bootstrap_servers = "{KAFKA}"
batch_max_bytes = 1048576

[aws]
region = "ap-northeast-2"
endpoint_url = "{LOCALSTACK_URL}"

[[sources]]
name = "cloudtrail"
log_group = "{LOG_GROUP}"
topic = "{TOPIC}"
''', encoding="utf-8")
    return config_path, checkpoint_path

# 토픽을 처음부터 읽어 이번 실행(run_id)의 메시지만 모음
def read_messages(run_id):
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-{run_id}",    # 처음 보는 그룹 -> 저장된 읽은 위치가 없음
        "auto.offset.reset": "earliest",    # 읽은 위치가 없으면 토픽의 처음부터
    })

    consumer.subscribe([TOPIC]) # consumer가 이 토픽을 읽겠다고 등록

    found = []
    empty_polls = 0    # 연속으로 빈손인 횟수
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS

    try:
        # 5건을 찾은 뒤에도 5초 동안 더 읽어서 중복이 없는지까지 확인
        while (time.monotonic() < deadline) and not ((len(found) >= SAMPLE_COUNT) and (empty_polls >= 5)):
            msg = consumer.poll(1.0)    # 최대 1초 기다려서 메시지를 가져옴
            if msg is None or msg.error():
                empty_polls += 1
                continue
            # 가져온 경우 empty_poll 값 초기화
            empty_polls = 0
            if run_id.encode() in msg.value():    # 메시지 안에 이번 실행 번호 글자가 있는지 확인
                found.append(msg.value())
    finally:
        consumer.close()
    return found

# 로그 그룹의 견본 5건을 에이전트가 원본 그대로 logs.raw.trail에 보내고 체크포인트 파일을 만드는지 확인
def test_collect_agent_reads_log_group(log_group, tmp_path):

    # Given: 로그 그룹에 견본 5건, 체크포인트 파일 없음
    run_id, samples = log_group
    config_path, checkpoint_path = write_config(tmp_path)
    assert not checkpoint_path.exists() # 체크포인트 파일이 실제로 없는지 확인

    # When: 에이전트를 띄우고 한 주기가 돔
    # 에이전트를 별도 프로그램으로 실행
    # C:/rookies6/final_project/.venv-collector/Scripts/python.exe -m collector_agent C:/Users/.../config.toml
    agent = subprocess.Popen([sys.executable, "-m", "collector_agent", str(config_path)])

    try:
        # 체크포인트 파일이 생길 때까지 기다림 (= 첫 묶음이 확인을 받고 저장됨)
        deadline = time.monotonic() + WAIT_LIMIT_SECONDS
        # 체크포인트 파일이 아직 없고, 에이전트가 살아 있고, 60초가 안 지났으면
        while (not checkpoint_path.exists()) and (agent.poll() is None) and (time.monotonic() < deadline):
            time.sleep(1)   # 1초 쉬고 다시 확인
        time.sleep(POLL_SECONDS)    # 한 주기 더, 같은 로그를 다시 보내지 않는지 보려고
        assert agent.poll() is None    # 에이전트가 도중에 죽지 않음
    finally:
        agent.terminate()    # 시험이 실패해도 에이전트는 꼭 멈춤
        agent.wait(timeout=10)    # 실제로 끝날 때까지 최대 10초 기다림

    # Then: logs.raw.trail에 5건, 값이 견본 원본 그대로, 중복 없음
    received = read_messages(run_id)
    assert sorted(received) == sorted(samples)

    # Then: 체크포인트 파일이 생겼고 5건이 적힘
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert len(checkpoint["cloudtrail"]["event_ids"]) == SAMPLE_COUNT
