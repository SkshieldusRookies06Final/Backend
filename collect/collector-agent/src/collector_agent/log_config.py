import json
import logging
import sys

from datetime import datetime, timezone

# 로그 한 건을 JSON으로 변환하는 클래스
class JsonFormatter(logging.Formatter):
    # logging.Formatter의 format 함수를 재정의
    def format(self, record):
        entry = {
            # 로그가 만들어진 시각(UTC)
            "time" : datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level" : record.levelname,    # 로그 레벨
            "logger" : record.name,    # 로그를 생성한 모듈 이름
            "message" : record.getMessage(),    # 로그 메시지
        }

        # log에서 extra로 넘긴 fields를 entry에 덧붙임
        # extra 없이 부른 로그에는 fields가 없어 record.fields로 바로 쓰면 오류가 나므로 없으면 {}를 씀
        entry.update(getattr(record, "fields", {}))
        # 딕셔너리 "entry"를 JSON으로 변경, ensure_ascii = False를 활성화하여 한글을 그대로 넘김
        return json.dumps(entry, ensure_ascii=False)

# 에이전트가 시작할 때 호출하여 로깅을 설정하는 함수
def setup_logging(level=logging.INFO):
    handler = logging.StreamHandler(sys.stdout) # 표준 출력의 handler 정의
    handler.setFormatter(JsonFormatter())   # 위에서 정의한 Formatter 적용

    root = logging.getLogger()  # 모든 Logger 중 최상위 Logger 호출
    root.handlers = [handler]   # 우리가 정의한 handler만으로 설정
    root.setLevel(level)    # level보다 낮은 로그는 무시하도록 설정
