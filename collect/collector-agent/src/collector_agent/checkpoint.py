import json
import os

# 체크포인트 파일을 읽어 로그 소스 별 기록을 돌려주는 함수
def load_checkpoint(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f) # json 문자열을 load
    except FileNotFoundError:
        return {}   # file을 찾을 수 없으면 빈 기록 반환

# 체크포인트를 파일에 저장하는 함수
def save_checkpoint(path, checkpoint):
    tmp_path = path + ".tmp"    # 같은 폴더 이름으로 임시 파일 경로 생성
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(checkpoint, f, ensure_ascii=False)    # checkpoint 내용을 파일에 json으로 작성
        f.flush()   # 파이썬 버퍼 -> os로 flush
        os.fsync(f.fileno())    # os가 디스크에 실제로 작성하기를 기다림
    os.replace(tmp_path, path)  # 파일 이름을 tmp_path -> path로 변경