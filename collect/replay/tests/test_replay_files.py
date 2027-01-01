from pathlib import Path

import pytest

from replay.replay_files import find_replay_file, load_replay_files

TABLE = Path(__file__).parents[1] / "replay_files.toml"    # collect/replay/replay_files.toml

# 파일 표에 회차 번호 1~28이 모두 있는지 확인
def test_table_has_all_rounds():
    files = load_replay_files(TABLE)

    assert sorted(files.keys()) == list(range(1, 29))

# 회차 번호를 주면 그 번호의 파일 정보와 경로가 나오는지 확인
def test_find_returns_info_and_path(tmp_path):
    files = {1: {"round": 1, "path": "attack/01.json", "rule": "R-001"}}
    (tmp_path / "attack").mkdir()
    (tmp_path / "attack" / "01.json").write_text("{}")
    # 파일 정보, 경로
    info, path = find_replay_file(files, tmp_path, 1)

    assert info["rule"] == "R-001"
    assert path == tmp_path / "attack" / "01.json"

# 표에 없는 회차 번호면 오류가 나는지 확인
def test_unknown_round_raises(tmp_path):
    with pytest.raises(ValueError):
        find_replay_file({}, tmp_path, 99)

# 파일 표에는 있지만 폴더에 파일이 없으면 오류가 나는지 확인
def test_missing_file_raises(tmp_path):
    files = {1: {"round": 1, "path": "attack/01.json"}}

    with pytest.raises(FileNotFoundError):
        find_replay_file(files, tmp_path, 1)