from datetime import timedelta

# 기록의 eventTime을 리플레이하는 시각으로 바꾼 새 리스트로 반환
# 첫 기록은 시작 시각의 1밀리초 뒤, 다음 기록부터 1밀리초씩 늦은 시각을 넣음
# 모두 같은 시각을 넣으면 생기는 문제 두 가지를 막기 위함
# - 어느 기록이 먼저 발생했는지 알 수 없음
# - 내용이 같은 기록은 event_id도 같아져 한 건만 저장됨
def set_event_times(records, started_at):    # started_at: 시작 시각(UTC)
    changed = []
    for number, record in enumerate(records, start=1):
        event_time = started_at + timedelta(milliseconds=number)
        # %f는 마이크로초 6자리라 뒤의 3자리를 잘라 밀리초로 만듦
        text = event_time.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        # 기록을 복사하고 eventTime만 바꿈
        changed.append({**record, "eventTime": text})
    return changed

# 콘솔 로그인 실패 반복 규칙(R-102)이 횟수를 세는 구간의 길이
R102_WINDOW_SECONDS = 300

# 리플레이를 시작할 시각을 반환
# R-102는 5분 구간마다 로그인 실패 횟수를 셈
# 기록이 두 구간으로 나뉘면 알림이 두 건 나올 수 있어,
# R-102 파일은 다음 구간이 시작하는 시각을 반환
def replay_start_time(rule, now):    # now: 현재 시각(UTC)
    if rule != "R-102":
        return now

    # 지금 구간이 시작한 뒤 지난 시간(초)
    passed = now.timestamp() % R102_WINDOW_SECONDS
    if passed == 0:    # 지금이 구간의 시작
        return now
    return now + timedelta(seconds=R102_WINDOW_SECONDS - passed)    # 다음 구간 반환
