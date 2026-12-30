from importlib.util import find_spec

# boto3가 있으면(PC 환경 해당) 수집 시험을 모두 실행함
# 없으면(시험 컨테이너 환경 해당) 수집 시험을 읽다가 오류가 나 다른 시험까지 멈추므로, 그때만 읽지 않음
collect_ignore_glob = (
    # boto3가 있으면 제외 리스트는 빈 리스트 / 없으면 제외 리스트에 test_*.py 넣음
    [] if find_spec("boto3") else ["test_*.py"]
)