import json
from datetime import datetime

# 파일에 든 CloudTrail 기록을 한 건씩 나눠 리스트로 반환
# 정규화가 메시지 하나를 기록 한 건으로 읽기 때문에 나눠야 함
# 읽을 수 없는 기록이 하나라도 있으면 오류 발생(일부만 보내지 않게 하기 위함)
# 파일 모양은 세 가지
# - {"Records": [기록, 기록]}
# - [기록, 기록]
# - 한 줄에 기록 하나
def read_records(path):
    text = path.read_text(encoding="utf-8") # 파일 내용을 그대로 가져옴

    try:
        data = json.loads(text)    # 가져온 긴 문자열 text를 파이썬 값으로 변환
    except json.JSONDecodeError:
        # 한 번에 읽을 수 없으면 한 줄씩 읽음
        # 읽을 수 없는 줄이 있으면 여기서 JSONDecodeError가 다시 발생하고, 처리하지 않음
        lines = text.splitlines()
        return [json.loads(line) for line in lines if line.strip()]
    
    # 한 번에 읽은 경우, 모양에 따라 기록을 꺼냄(list / dict)
    if isinstance(data, list):    # [기록, 기록]
        return data
    if isinstance(data, dict) and "Records" in data:
        return data["Records"]    # {"Records": [기록, 기록]}
    return [data]    # 한 줄에 기록 하나인데 한 줄뿐인 파일

# eventTime 글자를 datetime으로 변환
# 실제 시각인지 확인하고, 기록의 순서를 비교할 때 사용
# 시각으로 변환할 수 없으면 KeyError, TypeError, ValueError 중 하나 발생
def parse_event_time(record):
    return datetime.strptime(record["eventTime"], "%Y-%m-%dT%H:%M:%SZ")

# 보낼 수 없는 기록이 하나라도 있으면 ValueError 발생
# 일부만 보내면 공격 기록이 빠져 규칙이 놓친 것처럼 보이기 때문
def check_records(records):
    if not records:
        raise ValueError("기록이 한 건도 없음")

    for number, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"{number}번째 기록이 JSON 객체가 아님")

        try:
            parse_event_time(record)
        # KeyError: record 딕셔너리에 eventTime 키가 없음
        # TypeError: 시각 값이 문자열이 아님
        # ValueError: 시각 형식이 아님
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"{number}번째 기록의 eventTime을 읽을 수 없음")

# 기록을 일어난 순서로 정렬한 새 리스트로 반환
# 시각이 같은 기록은 파일에 적힌 순서로 정함
# 최근 기록부터 적힌 파일은 적힌 순서가 반대라 먼저 뒤집음
def sort_records(records):
    ordered = list(records)    # 받은 리스트를 바꾸지 않게 복사

    # 첫 기록이 마지막 기록보다 늦으면 최근 기록부터 적힌 파일이므로 먼저 뒤집음
    if parse_event_time(ordered[0]) > parse_event_time(ordered[-1]):
        ordered.reverse()

    # sort는 시각이 같은 기록의 앞뒤 순서를 바꾸지 않음
    ordered.sort(key=parse_event_time)
    return ordered
