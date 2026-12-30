import pytest

import collector_agent.checkpoint as checkpoint_module
from collector_agent.checkpoint import load_checkpoint, save_checkpoint, update_source, send_and_save

MINUTE = 60 * 1000  # MS 단위

# 시:분을 MS로 변환하는 함수
def at(hour, minute):
    return (hour * 60 + minute) * MINUTE

# 로그 이벤트 형태로 만들어주는 함수
def event(event_id, timestamp):
    return {"eventId" : event_id, "timestamp" : timestamp, "message" : '{"eventName" : "x"}'}

# --- 파일 읽기 / 쓰기 ---
# 체크포인트 파일이 없으면 빈 기록이 나오는지 확인
def test_load_missing_file_returns_empty(tmp_path):
    # 파일이 없으면 빈 기록
    assert load_checkpoint(tmp_path / "checkpoint.json") == {}

# 쓴 내용이 그대로 읽히고 임시 파일이 남지 않는지 확인
def test_save_then_load_returns_same(tmp_path):
    path = str(tmp_path / "checkpoint.json")
    # 테스트용 체크포인트
    data = {"cloudtrail" : {"timestamp" : at(10, 0), "event_ids" : {"A" : at(10, 0)}}}

    save_checkpoint(path, data)

    assert load_checkpoint(path) == data    # load한 체크포인트가 테스트용 체크포인트와 같은지 확인
    # tmp_path 폴더 안 .tmp 파일이 남지 않는지 확인
    assert sorted(p.name for p in tmp_path.iterdir()) == ["checkpoint.json"]

# 쓰는 도중에 실패해도 예전 체크포인트 파일이 그대로 남는지 확인
def test_save_failure_keeps_old_file(tmp_path, monkeypatch):
    path = str(tmp_path / "checkpoint.json")
    old = {"cloudtrail" : {"timestamp" : 1, "event_ids" : {}}}
    save_checkpoint(path, old)

    # 디스크에 쓰는 도중 꺼진 것처럼 fsync에서 오류를 발생시킴
    def broken_fsync(fd):
        raise OSError("쓰는 도중 꺼짐")
    monkeypatch.setattr(checkpoint_module.os, "fsync", broken_fsync)

    # save_checkpoint 안의 fsync에서 오류 발생
    with pytest.raises(OSError):
        save_checkpoint(path, {"cloudtrail" : {"timestamp" : 2, "event_ids" : {}}})
    assert load_checkpoint(path) == old

# --- 기록 갱신 ---
# 가장 늦은 시각을 기록하는지 확인
def test_update_picks_latest_time_not_last_sent():
    checkpoint = {}
    update_source(checkpoint, "cloudtrail", [event("C", at(10, 3)), event("D", at(10, 20)), event("E", at(10, 5))])
    # 묶음 내의 가장 늦은 시각과 같은지 검사
    assert checkpoint["cloudtrail"]["timestamp"] == at(10, 20)

# 이른 시각의 로그가 늦게 들어와도 가장 늦은 시각이 바뀌지 않는지 확인
def test_update_does_not_move_time_backward():
    checkpoint = {"cloudtrail" : {"timestamp" : at(10, 20), "event_ids" : {}}}
    update_source(checkpoint, "cloudtrail", [event("F", at(10, 10))])
    assert checkpoint["cloudtrail"]["timestamp"] == at(10, 20)

# 한 소스를 갱신해도 다른 소스의 기록은 변하지 않는지 확인
def test_update_keeps_other_source():
    waf = {"timestamp" : 7, "event_ids" : {"x" : 7}}
    checkpoint = {"waf" : dict(waf)}
    update_source(checkpoint, "cloudtrail", [event("A", at(10, 0))])
    # cloudtrail에 대해 update 했기 때문에 waf는 그대로여야함
    assert checkpoint["waf"] == waf

# 빈 묶음을 넣으면 기록을 만들지도 바꾸지도 않는지 확인
def test_update_with_no_events_changes_nothing():
    checkpoint = {}
    update_source(checkpoint, "cloudtrail", [])
    assert checkpoint == {}

# 가장 늦은 시각에서 15분보다 오래된 eventId는 지우고, 경계값은 남는지 확인
def test_update_drops_event_ids_older_than_lookback():
    checkpoint = {"cloudtrail" : {"timestamp" : at(10, 0), "event_ids" : {"A" : at(9, 50), "B" : at(10, 0)}}}
    update_source(checkpoint, "cloudtrail", [event("C", at(10, 3)), event("D", at(10, 20)), event("E", at(10, 5))])
    # 10:20 -> 10:05분까지의 기록이 남아야 함
    assert sorted(checkpoint["cloudtrail"]["event_ids"]) == ["D", "E"]

# --- 보낸 뒤 체크포인트 쓰기 ---
# 확인을 받으면 원본 로그를 바이트로 보내고 체크포인트 파일을 갱신하는지 확인
def test_send_and_save_writes_checkpoint_after_ack(tmp_path, monkeypatch):
    path = str(tmp_path / "checkpoint.json")
    sent = []
    # test 동안 send_and_save 함수가 부르는 send_until_acked 함수가 아래의 lambda 함수로 변경됨
    # 진짜 kafka 대신 테스트 목적
    monkeypatch.setattr(checkpoint_module, "send_until_acked", lambda producer, topic, messages: sent.append(messages))

    send_and_save(None, "logs.raw.trail", "cloudtrail", [event("A", at(10, 0))], {}, path)

    assert sent == [[b'{"eventName" : "x"}']]   # send에 잘 append 되었는지 확인
    assert load_checkpoint(path)["cloudtrail"]["timestamp"] == at(10, 0)

# 확인을 받지 못하고 끝나면 체크포인트 파일이 그대로인지 확인
def test_send_and_save_keeps_checkpoint_when_not_acked(tmp_path, monkeypatch):
    path = str(tmp_path / "checkpoint.json")
    old = {"cloudtrail" : {"timestamp" : 1, "event_ids" : {}}}
    save_checkpoint(path, old)

    def never_acked(producer, topic, messages):
        raise RuntimeError("확인 없음")
    monkeypatch.setattr(checkpoint_module, "send_until_acked", never_acked)

    with pytest.raises(RuntimeError):
        send_and_save(None, "logs.raw.trail", "cloudtrail", [event("A", at(10, 0))], dict(old), path)

    assert load_checkpoint(path) == old # 이전 체크포인트와 같은지 확인