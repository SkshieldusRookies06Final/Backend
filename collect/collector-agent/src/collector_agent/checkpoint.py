import json
import os
import threading
from collector_agent.sender import send_until_acked

LOOKBACK_SECONDS = 900

save_lock = threading.Lock()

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

# 체크포인트를 갱신하는 함수
def update_source(checkpoint, source, events):
    if not events:  # 새 로그가 없는 경우 아무것도 하지 않음
        return 
    # 체크포인트에서 기록 읽어오기
    record = checkpoint.get(source, {"timestamp" : 0, "event_ids" : {}})

    latest = record["timestamp"]
    event_ids = dict(record["event_ids"])

    for event in events:
        event_ids[event["eventId"]] = event["timestamp"]    # event마다 event의 id와 시각을 저장
        latest = max(latest, event["timestamp"])    # event 묶음 중 가장 늦은 시각

    cutoff = latest - (LOOKBACK_SECONDS * 1000) # cutoff 시간보다 이른 로그는 걸러 내기

    kept = {}
    # time이 cutoff 이전인 로그는 거르기
    for eventid, timestamp in event_ids.items():
        if timestamp >= cutoff:
            kept[eventid] = timestamp
    event_ids = kept
    # 체크포인트 갱신
    checkpoint[source] = {"timestamp" : latest, "event_ids" : event_ids}    

# 로그 한 묶음을 확인받을 때까지 보낸 뒤, 그 소스의 체크포인트를 갱신해 파일에 쓰는 함수
def send_and_save(producer, topic, source, events, checkpoint, path):
    if not events:  # 새 로그가 없는 경우 아무것도 하지 않음
        return
    # 메시지 값은 원본 로그 그대로 반영
    messages = [event["message"].encode("utf-8") for event in events]

    send_until_acked(producer, topic, messages) # 로그 묶음 전송, 오래 걸릴 수 있으므로 잠금 밖에서 수행

    # 소스 스레드들이 같은 체크포인트 파일에 동시에 쓰면 파일이 섞이므로 한 스레드씩 저장하기 위해 lock 사용
    with save_lock:
        update_source(checkpoint, source, events)   # 체크포인트 갱신
        save_checkpoint(path, checkpoint)   # 체크포인트를 파일에 저장