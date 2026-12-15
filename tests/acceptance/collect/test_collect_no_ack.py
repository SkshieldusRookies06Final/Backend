import json
import socket
import threading
import time

import pytest

from collector_agent import sender
from collector_agent.checkpoint import save_checkpoint, send_and_save

WAIT_LIMIT_SECONDS = 120    # 재전송을 기다리는 최대 시간(넘으면 실패)

# 연결은 받지만 답은 하지 않는 가짜 브로커로, 에이전트 입장에서는 브로커에 도달했는데 확인이 오지 않는 상황
@pytest.fixture
def silent_broker():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    connections = []    # 받았고, 유지 중인 연결의 리스트

    def accept_forever():
        while True:
            try:
                connection, address = server.accept()
                connections.append(connection)
            except OSError:
                return

    # daemon: 테스트가 끝나면 같이 종료
    threading.Thread(target=accept_forever, daemon=True).start()

    # server.getsockname() -> ("127.0.0.1", port number)
    yield f"127.0.0.1:{server.getsockname()[1]}"

    # 종료 과정
    server.close()
    for connection in connections:
        connection.close()

# 브로커가 확인을 주지 않으면 체크포인트가 그대로이고, 같은 한 건을 계속 다시 보내는지 확인
def test_collect_no_ack_keeps_position(silent_broker, tmp_path, monkeypatch, caplog):
    # Given: 이미 저장된 체크포인트가 있음
    path = str(tmp_path / "checkpoint.json")
    save_checkpoint(path, {"cloudtrail": {"timestamp": 1000, "event_ids": {"A": 1000}}})
    saved_before = open(path, "rb").read()    # 보내기 전 파일 내용(바이트로) 그대로 기억

    sent = []   # 보낸 내용들을 기억 할 리스트 정의
    real_send_batch = sender.send_batch # 진짜 send_batch 함수 저장

    def record_and_send(producer, topic, messages):
        sent.append(list(messages))
        return real_send_batch(producer, topic, messages)

    # send_batch를 test 동안 record_and_send로 변경
    monkeypatch.setattr(sender, "send_batch", record_and_send)

    producer = sender.create_producer(silent_broker, 1048576)    # 가짜 브로커로 연결, batch 상한은 OWNERS.md 문서 기본값
    event = {"eventId": "B", "timestamp": 2000, "message": '{"eventName": "ConsoleLogin"}'}
    checkpoint = json.loads(saved_before)    # 저장된 체크포인트를 파이썬 dict로 변경하여 저장

    # When: 에이전트가 한 건을 보냄. real_send_batch에서 확인이 안 와서 끝나지 않으므로 다른 thread에서 따로 돌림
    threading.Thread(
        target=send_and_save,
        args=(producer, "logs.raw.trail", "cloudtrail", [event], checkpoint, path),
        daemon=True,
    ).start()

    # 세 번 보낼 때까지(첫 전송 + 재전송 2번) 1초씩 확인하며 기다림
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS
    while len(sent) < 3 and time.monotonic() < deadline:
        time.sleep(1)

    # Then: 같은 건을 재전송함
    assert len(sent) >= 3
    assert all(batch == [b'{"eventName": "ConsoleLogin"}'] for batch in sent)    # 매번 똑같은 건

    # type이 retry인 기록 모으기
    retries = [r for r in caplog.records if getattr(r, "fields", {}).get("type") == "retry"]
    assert len(retries) == len(sent) - 1    # 재전송마다 retry 로그(재전송은 2번)

    # Then: 오프셋(체크포인트 파일)이 그대로임
    assert open(path, "rb").read() == saved_before


