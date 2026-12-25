import pytest
import logging

from botocore.exceptions import ClientError # AWS가 요청을 거절한 경우
from collector_agent.__main__ import poll_once, log_counts
from collector_agent.checkpoint import load_checkpoint

from test_log_groups import FakeLogsClient, event
from test_sender import FakeProducer, logs_of_type

# 테스트에 사용할 로그 소스
SOURCE = {"name" : "cloudtrail", "log_group" : "soc-cloudtrail", "topic" : "logs.raw.trail"}

# 첫 호출부터 AWS가 요청을 거절하는 가짜 클라이언트(권한 없음)
class DeniedLogsClient:
    def filter_log_events(self, **params):
        raise ClientError(
            {"Error" : {"Code" : "AccessDeniedException", "Message" : "권한 없음"}},
            "FilterLogEvents",
        )

# 건수를 0부터 세는 새 딕셔너리
def new_count():
    return {"sent" : 0, "pending" : 0}

# 쪽 두 개를 모두 보내고 체크포인트와 건수를 갱신하는지 확인
def test_poll_once_sends_all_pages_and_saves(tmp_path):
    path = str(tmp_path / "checkpoint.json")
    client = FakeLogsClient([[event("A", 1000), event("B", 2000)], [event("C", 3000)]])

    producer = FakeProducer()
    count = new_count()

    poll_once(client, producer, SOURCE, {}, path, count)

    # 세 건 모두 위에서 정의한 SOURCE의 토픽으로, 원본 그대로 보냄
    assert producer.produced == [("logs.raw.trail", b'{"eventName" : "x"}')] * 3
    # 파일에 마지막 시각과 보낸 eventId가 저장됨
    assert load_checkpoint(path) == {
        "cloudtrail" : {"timestamp" : 3000, "event_ids" : {"A" : 1000, "B" : 2000, "C" : 3000}}
    }
    assert count == {"sent" : 3, "pending" : 0}

# 첫 쪽에서 AWS가 거절하면 아무것도 보내지 않고, 체크포인트도 쓰지 않고, 로그만 남기는지 확인
def test_poll_once_first_page_denied_keeps_checkpoint(tmp_path, caplog):
    path = str(tmp_path / "checkpoint.json")
    producer = FakeProducer()
    count = new_count()
    # ClientError 예외는 poll_once 안에서 처리되고, 밖으로 나오지 않음 
    poll_once(DeniedLogsClient(), producer, SOURCE, {}, path, count)

    assert producer.produced == []
    assert not (tmp_path / "checkpoint.json").exists()  # 체크포인트 파일이 생기지 않음
    assert count == {"sent" : 0, "pending" : 0}
    failed = logs_of_type(caplog, "fetch_failed")
    assert len(failed) == 1
    assert failed[0].fields["source"] == "cloudtrail"

# 둘째 쪽에서 연결이 끊기면 첫 쪽까지만 보내고 저장하는지 확인
def test_poll_once_second_page_fails_saves_first_page_only(tmp_path, caplog):
    path = str(tmp_path / "checkpoint.json")
    client = FakeLogsClient([[event("A", 1000)], [event("B", 2000)]], fail_at=2)
    producer = FakeProducer()
    count = new_count()

    poll_once(client, producer, SOURCE, {}, path, count)

    assert len(producer.produced) == 1  # 첫 쪽 A만 보냄
    assert load_checkpoint(path) == {"cloudtrail" : {"timestamp" : 1000, "event_ids" : {"A" : 1000}}}
    assert count == {"sent" : 1, "pending" : 0}
    assert len(logs_of_type(caplog, "fetch_failed")) == 1

# 코드 버그는 잡지 않고 그대로 올라오는지 확인
def test_poll_once_does_not_hide_code_bug(tmp_path):
    path = str(tmp_path / "checkpoint.json")
    client = FakeLogsClient([[event("A", 1000)]])
    # log_group이 제외된 잘못된 source
    broken_source = {"name" : "cloudtrail", "topic" : "logs.raw.trail"}

    with pytest.raises(KeyError):   # KeyError는 poll_once 내부에서 처리되지 않음
        poll_once(client, FakeProducer(), broken_source, {}, path, new_count())

# 건수 로그가 소스별 보낸 수와 못 보낸 수를 남기고, 보낸 수만 0으로 되돌리는지 확인
def test_log_counts_logs_and_resets_sent(caplog):
    caplog.set_level(logging.INFO)  # Info 로그도 모으도록 설정
    counts = {"cloudtrail" : {"sent" : 5, "pending" : 2}}

    log_counts(counts)  # INFO 레벨으로 건수 로그 작성

    logs = logs_of_type(caplog, "count")
    assert len(logs) == 1
    assert logs[0].fields == {"type" : "count", "source" : "cloudtrail", "sent" : 5, "pending" : 2}
    assert counts == {"cloudtrail" : {"sent" : 0, "pending" : 2}}  # 보낸 수만 0으로 되돌려야함

