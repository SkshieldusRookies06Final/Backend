import tomllib
from pathlib import Path

# 파일 표를 읽어 {회차 번호: 파일 정보}로 반환
# 예: {1: {"round": 1, "kind": "attack", "path": "attack/01_...json", ...}, }
def load_replay_files(table_path):
    with open(table_path, "rb") as f:   # tomllib은 바이트로 연 파일만 읽음
        table = tomllib.load(f)
    return {row["round"]: row for row in table["files"]}

# 회차 번호의 파일 정보와 실제 파일 경로를 반환
# 예: ({"round": 1, "kind": "attack", ...}, Path("replay_data/attack/01_...json"))
def find_replay_file(files, data_dir, round_number):
    if round_number not in files:
        raise ValueError(f"파일 표에 없는 회차 번호: {round_number}")

    info = files[round_number]
    path = Path(data_dir) / info["path"]
    if not path.is_file():
        raise FileNotFoundError(f"리플레이할 파일이 없음: {path}")

    return info, path