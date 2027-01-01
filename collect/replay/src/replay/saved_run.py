import json
import os

# 보낼 기록을 파일로 저장
# 보내다 멈추면 어디까지 들어갔는지 알 수 없어 처음부터 다시 보냄
# 그때 시각을 새로 넣으면 event_id가 달라져 이미 들어간 기록이 또 저장됨
# 보낼 기록을 저장해 두고 쓰면 event_id가 같아 중복으로 가려짐
# 첫 줄은 리플레이 정보(info), 둘째 줄부터 한 줄에 기록 하나씩 작성됨
def save_run(path, info, records):
    lines = [json.dumps(info)]
    for record in records:
        lines.append(json.dumps(record))

    # 쓰다가 멈춘 파일을 완성된 파일로 읽지 않게, 임시 이름으로 다 쓴 뒤 이름을 바꿈
    tmp_path = path.with_name(path.name + ".tmp")
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
        f.flush()               # 파이썬 버퍼 -> OS
        os.fsync(f.fileno())    # OS -> 디스크
    os.replace(tmp_path, path)

# 저장한 파일을 읽어 리플레이 정보와 보낼 메시지를 반환
# 저장한 바이트를 그대로 써서 다시 보내도 event_id가 바뀌지 않음
def load_run(path):
    lines = path.read_bytes().split(b"\n")
    return json.loads(lines[0]), lines[1:]  # info, records
