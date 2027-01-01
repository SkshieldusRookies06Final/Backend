import json
import os
import subprocess
import sys

from pathlib import Path
from uuid import uuid4

from confluent_kafka import Consumer

from normalize_support import (
    KAFKA,
    NORMALIZED_TOPIC,
    RAW_TOPIC,
    end_offsets,
    read_messages,
    read_normalized_events,
)

BACKEND_REPO = Path(__file__).resolve().parents[3]
COLLECT_DIR = BACKEND_REPO / "collect"

# 리플레이 설정, 경로는 시험용 임시 폴더 기준
CONFIG = f"""
files_table = "files.toml"
data_dir = "."
saved_path = "run.jsonl"

[kafka]
bootstrap_servers = "{KAFKA}"
batch_max_bytes = 1048576
"""

# CloudTrail 기록 하나를 만듦
def make_record(run_id, name, event_time):
    return {
        "eventID": run_id,
        "eventTime": event_time,
        "eventName": name,
        "eventSource": "iam.amazonaws.com",
        "sourceIPAddress": "192.0.2.10",
    }

# text를 파일로 만들어 리플레이하고 실행 결과를 반환
# kind: attack(공격) | control(대조군)
def run_replay(tmp_path, text, kind="control"):
    files = {
        "records.json": text,
        "config.toml": CONFIG,
        "files.toml": (
            '[[files]]\n'
            'round = 1\n'
            f'kind = "{kind}"\n'
            'path = "records.json"\n'
        ),
    }
    for name, content in files.items(): # text로 된 파일을 실제 임시 파일에 작성
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")

    # AWS 자격 증명 없이도 끝까지 도는지 보려고
    # 자격 증명을 찾을 수 있는 두 곳을 모두 막음
    # 1. 환경 변수: AWS_로 시작하는 것을 뺌
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("AWS_")
    }
    # 2. 홈 폴더의 자격 증명 파일: 홈을 임시 폴더로 바꿈
    # 임시 폴더에는 자격 증명 파일이 없음
    env["HOME"] = str(tmp_path)           # Linux · macOS
    env["USERPROFILE"] = str(tmp_path)    # Windows

    env["PYTHONUTF8"] = "1"    # 한글 로그를 UTF-8로 출력
    # import할 코드를 찾는 폴더
    env["PYTHONPATH"] = os.pathsep.join([
        str(COLLECT_DIR / "replay/src"),
        str(COLLECT_DIR / "collector-agent/src"),
    ])

    return subprocess.run(
        [sys.executable, "-m", "replay",
         "config.toml", "1"],
        cwd=tmp_path,
        env=env,
        timeout=60,    # 60초 안에 끝나지 않으면 실패
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

# 브로커에 접속해 토픽의 메시지를 읽는 컨슈머 제작
def create_consumer(run_id):
    return Consumer({
        "bootstrap.servers": KAFKA,
        "group.id": f"test-replay-{run_id}",
        "enable.auto.commit": False,
        "allow.auto.create.topics": False,
    })

# 리플레이하고, 정규화 이벤트를 발생 시각 순으로 반환
def replay_and_read(tmp_path, run_id, text, count, kind="control"):
    consumer = create_consumer(run_id)
    try:
        # 보내기 전에 읽기 시작 위치를 지정
        consumer.assign(end_offsets(consumer, NORMALIZED_TOPIC))
        result = run_replay(tmp_path, text, kind)
        # 실패하면 리플레이가 남긴 로그를 보여 줌
        assert result.returncode == 0, (result.stdout + result.stderr)
        events = read_normalized_events(consumer, run_id, count)
    finally:
        consumer.close()
    # 시각 순서로 정렬 후 반환
    return sorted(events, key=lambda event: event["@timestamp"])

# 파일 모양과 적힌 순서가 달라도
# 정규화 이벤트의 시각 순서가 원본과 같은지 확인
def test_replay_cloudtrail_keeps_original_order(tmp_path):
    seconds = {"A": 0, "B": 1, "C": 1, "D": 2, "E": 3}

    # (파일 모양, 파일에 적힌 순서)
    cases = [
        ("lines", "ABCDE"),      # 오래된 기록부터
        ("array", "EDCBA"),      # 최근 기록부터
        ("Records", "BADCE"),    # 순서를 섞음
    ]

    for shape, order in cases:
        run_id = uuid4().hex
        records = [
            make_record(run_id, name, f"2026-12-17T00:00:0{seconds[name]}Z")
            for name in order
        ]

        # lines: 기록마다 따로 바꿔 줄바꿈으로 이음
        # {"eventName": "A", ...}
        # {"eventName": "B", ...}
        if shape == "lines":
            text = "\n".join(json.dumps(record) for record in records)
        # array: 목록을 통째로 바꿈  
        # [{"eventName": "E", ...}, {"eventName": "D", ...}]
        elif shape == "array":
            text = json.dumps(records)
        # Records: 목록을 딕셔너리에 넣어 바꿈
        # {"Records": [{"eventName": "B", ...}, ...]}
        else:
            text = json.dumps({"Records": records})

        events = replay_and_read(tmp_path, run_id, text, len(records))
        names = [event["event_name"] for event in events]
        assert names == ["A", "B", "C", "D", "E"], shape

# AWS 자격 증명이 없어도 끝까지 돌고, 보낸 건수만큼 정규화되는지 확인
def test_replay_runs_without_aws_credentials(tmp_path):
    run_id = uuid4().hex
    # 공격에 쓰이는 API 호출 이름
    names = [
        "StopLogging",         # 활동 기록 중지
        "DeleteTrail",         # 활동 기록 삭제
        "AttachUserPolicy",    # 사용자에게 권한 부여
    ]
    records = [make_record(run_id, name, "2026-12-17T00:00:00Z") for name in names]

    events = replay_and_read(tmp_path, run_id, json.dumps(records), len(records), kind="attack")
    assert [e["event_name"] for e in events] == names

# 10건 가운데 한 건에 eventTime이 없으면 한 건도 보내지 않고 오류로 끝나는지 확인
def test_replay_broken_file_sends_nothing(tmp_path):
    run_id = uuid4().hex
    records = [
        make_record(run_id, "ListRoles", f"2026-12-17T00:00:0{number}Z")
        for number in range(10)
    ]
    del records[5]["eventTime"]    # 여섯 번째 기록의 eventTime 삭제

    consumer = create_consumer(run_id)
    try:
        # raw 토픽을 읽기로 설정
        consumer.assign(end_offsets(consumer, RAW_TOPIC))
        result = run_replay(tmp_path, json.dumps(records))
        # 약 5초 동안 읽어 들어온 것이 있는지 확인
        messages = read_messages(consumer, run_id, 0)
    finally:
        consumer.close()

    assert messages == []    # raw 토픽에 0건
    assert result.returncode == 1, (result.stdout + result.stderr)

    # 출력한 로그 한 줄이 Error 로그인지 확인
    log = json.loads(result.stdout)
    assert log["level"] == "ERROR"
    assert log["type"] == "replay_read_failed"