import logging
import pytest

import collector_agent.sender as sender
from collector_agent.sender import send_batch, send_until_acked, producer_config
from collector_agent.log_config import JsonFormatter

# test에만 사용되는 가짜 producer 클래스
class FakeProducer:
    def __init__(self, error=None):
        self.error = error  # flush 때 on_delivery에 넘길 오류(error가 None이어야 성공)
        self.produced = []
        self.callbacks = []

    def produce(self, topic, value, on_delivery):
        self.produced.append((topic, value))    # produce로 넘어온 (토픽, 값)
        self.callbacks.append(on_delivery)

    def flush(self):
        for callback in self.callbacks:
            callback(self.error, None)
        self.callbacks = []

# 숫자만 늘리는 가짜 시계
class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def monotonic(self):
        return self.now 

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds 

# 1. pytest가 테스트 함수들의 매개변수 이름 clock을 본다.
# 2. 같은 이름의 fixture 함수 clock()을 먼저 실행한다.
# 3. clock()이 돌려준 fake를 test의 clock 매개변수에 넣는다.
# 4. test가 끝나면 가짜 함수들을 원래대로 되돌린다.
@pytest.fixture
def clock(monkeypatch): # 테스트마다 가짜 시계를 sender.time.sleep, sender.time.monotonic에 끼워 넣음
    fake = FakeClock()
    monkeypatch.setattr(sender.time, "sleep", fake.sleep)
    monkeypatch.setattr(sender.time, "monotonic", fake.monotonic)
    return fake

# 정해 둔 결과(성공/실패)를 차례로 돌려주는 가짜 send_batch를 끼워 넣는 도우미
def use_fake_send_batch(monkeypatch, clock, results):
    calls = []  # 가짜 send_batch가 받은 묶음들

    def fake_send_batch(producer, topic, messages):
        calls.append(messages)
        clock.now += sender.SEND_TIMEOUT_SECONDS
        return results.pop(0)

    monkeypatch.setattr(sender, "send_batch", fake_send_batch)
    return calls

# caplog: 매개변수로 caplog를 쓰면 그 테스트 동안 logging으로 남긴 로그를 모아둠
# 로그 가운데 type 값이 같은 것만 고르는 함수
def logs_of_type(caplog, log_type): 
    result = []
    for r in caplog.records:
        fields = getattr(r, "fields", {})
        if fields.get("type") == log_type:
            result.append(r)
    return result

# --- send_batch ---
# 모든 메시지가 저장되면 True이고, 값이 그대로 토픽에 넘어가는지 확인
def test_send_batch_returns_true_when_all_acked():
    producer = FakeProducer(error=None)
    result = send_batch(producer, "logs.raw.trail", [b"a", b"b"])

    assert result is True
    assert producer.produced == [("logs.raw.trail", b"a"), ("logs.raw.trail", b"b")]

# 메시지가 하나라도 저장에 실패하면 False인지 확인
def test_send_batch_returns_false_when_any_not_acked():
    producer = FakeProducer(error="브로커 확인 없음")
    result = send_batch(producer, "logs.raw.trail", [b"a"])

    assert result is False
    assert producer.produced == [("logs.raw.trail", b"a")]    # 실패해도 보내기는 시도함

# --- send_until_acked ---
# 처음에 확인을 받으면 기다리지도, 로그를 남기지도 않는지 확인
def test_send_until_acked_no_retry_when_first_send_acked(monkeypatch, clock, caplog):
    use_fake_send_batch(monkeypatch, clock, [True])    # 첫 시도에 바로 성공한 케이스 흉내내기
    send_until_acked(None, "logs.raw.trail", [b"a"]) 

    assert clock.sleeps == []    # sleep을 한 번도 안 부름
    assert logs_of_type(caplog, "retry") == []    # retry 로그 없음

# 기다리는 시간이 1초부터 두 배씩 늘고 60초에서 멈추는지, 같은 묶음을 다시 보내는지 확인
def test_send_until_acked_doubles_wait_up_to_max(monkeypatch, clock):
    calls = use_fake_send_batch(monkeypatch, clock, [False] * 8 + [True])    # 8번 실패 후 성공
    send_until_acked(None, "logs.raw.trail", [b"a", b"b"])

    assert clock.sleeps == [1, 2, 4, 8, 16, 32, 60, 60]    # 64가 아니라 60에서 멈춤
    assert len(calls) == 9    # 8번 실패 + 1번 성공 = 9번 보냄
    assert all(messages == [b"a", b"b"] for messages in calls)    # 매번 같은 묶음

# 재전송마다 retry Warn을 남기고, 원본 로그 내용은 남기지 않는지 확인
def test_send_until_acked_logs_retry_each_time(monkeypatch, clock, caplog):
    use_fake_send_batch(monkeypatch, clock, [False, False, True])    # 2번 실패 후 성공

    with caplog.at_level(logging.WARNING):    # WARNING 이상 로그를 모음
        send_until_acked(None, "logs.raw.trail", [b"secret-log"])

    retries = logs_of_type(caplog, "retry")
    assert len(retries) == 2    # 실패한 횟수만큼 retry 로그
    assert all(r.levelno == logging.WARNING for r in retries)    # 레벨은 Warn
    assert all(r.fields["topic"] == "logs.raw.trail" for r in retries)    # 어느 소스의 재전송인지 확인

    printed = "\n".join(JsonFormatter().format(r) for r in caplog.records)
    assert "secret-log" not in printed

# 처음 보낸 뒤 5분이 지나야 no_ack_alarm을 남기고, 계속 실패해도 한 번만 남기는지 확인
def test_send_until_acked_logs_no_ack_alarm_once(monkeypatch, clock, caplog):
    use_fake_send_batch(monkeypatch, clock, [False] * 12 + [True])    # 12번 실패 후 성공(5분을 넘김)

    with caplog.at_level(logging.WARNING):
        send_until_acked(None, "logs.raw.trail", [b"a"])

    alarms = logs_of_type(caplog, "no_ack_alarm")
    assert len(alarms) == 1    # 계속 실패해도 한 번만 남김
    assert alarms[0].fields["no_ack_seconds"] >= sender.ALARM_SECONDS    # 5분이 지난 뒤에 남김
    assert alarms[0].fields["topic"] == "logs.raw.trail"

# 인증서 경로가 없으면 평문이고, 묶음 상한은 받은 값 그대로
def test_producer_config_without_ca_is_plaintext():
    config = producer_config("localhost:9092", 1048576) # ca_path 없음

    assert config["message.max.bytes"] == 1048576   
    assert "security.protocol" not in config    # TLS 설정이 없어야 평문

# 인증서 경로가 있으면 TLS
def test_producer_config_with_ca_uses_tls():
    config = producer_config("broker:9094", 1048576, ca_path="ca.pem")  # ca_path 존재

    assert config["security.protocol"] == "SSL"
    assert config["ssl.ca.location"] == "ca.pem"
    assert config["ssl.endpoint.identification.algorithm"] == "none"