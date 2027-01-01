import json
import os

import pytest

from replay.saved_run import load_run, save_run

RECORDS = [{"eventName": "A"}, {"eventName": "한글\n줄바꿈"}]

# 저장한 기록을 그대로 읽고, 임시 파일이 남지 않는지 확인
def test_save_and_load_run(tmp_path):
    path = tmp_path / "run.jsonl"
    save_run(path, {"round": 1}, RECORDS)

    info, messages = load_run(path)

    assert info == {"round": 1}
    assert [json.loads(message) for message in messages] == RECORDS
    assert os.listdir(tmp_path) == ["run.jsonl"]

# 임시 파일의 이름을 바꾸기 전에 멈추면 저장한 파일이 없는지 확인
def test_stop_before_rename(tmp_path, monkeypatch):
    path = tmp_path / "run.jsonl"

    def stop(src, dst):
        raise OSError("중단")
    # os.replace 함수를 stop함수로 임시 변경
    monkeypatch.setattr(os, "replace", stop)    

    with pytest.raises(OSError):
        save_run(path, {"round": 1}, RECORDS)
    assert not path.exists()    # 이름을 바꾸지 못했으므로 run.jsonl이 없음
