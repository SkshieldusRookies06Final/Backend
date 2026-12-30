import boto3    # python에서 AWS API를 호출하는 라이브러리
from collector_agent.checkpoint import LOOKBACK_SECONDS

# CloudWatch Logs 클라이언트를 만드는 함수
def create_logs_client(aws_config):
    endpoint = aws_config.get("endpoint_url")
    # 로컬: 가짜 키를 직접 넘김
    if endpoint:    
        return boto3.client(
            "logs",
            region_name = aws_config["region"],
            endpoint_url = endpoint,
            aws_access_key_id = "test",
            aws_secret_access_key = "test",
        )
    # 클라우드: 키 안 넘김 -> EC2에 붙은 역할의 임시 키를 boto3가 알아서 받아 씀
    return boto3.client("logs", region_name = aws_config["region"])

# 로그 그룹을 batch 단위로 읽어, 이미 보낸 로그를 제외한 batch를 하나씩 내주는 함수
# 조회가 실패하면 예외를 그대로 넘김 -> 잡아서 다음 주기에 다시 읽는 일은 __main__이 수행
def read_batches(client, log_group, record):
    params = {"logGroupName" : log_group}   # FilterLogEvents에 넘길 인자
    sent_ids = {}
    # 체크포인트에 source에 대한 기록(가장 늦은 시각(timestamp), 
    # timestamp에서 LOOKBACK_SECOND 앞까지 보낸 로그의 eventId 목록(event_ids))이 있는 경우
    if record is not None:
        params["startTime"] = record["timestamp"] - (LOOKBACK_SECONDS * 1000)
        sent_ids = record["event_ids"]

    while True:
        # FilterLogEvents는 한 번 호출하면 로그를 최대 1MB 또는 10000건만 돌려줌
        response = client.filter_log_events(**params)
        batch = []
        for e in response["events"]:
            if e["eventId"] not in sent_ids:    # 이미 보낸 로그가 아니면 batch에 추가
                batch.append(e)
        # batch된 목록을 내주고 멈춤 -> 
        # 그 로그들을 kafka로 보내고 체크포인트까지 쓴 뒤 다음 batch를 요청하면 다시 여기서 이어감
        yield batch

        token = response.get("nextToken")
        if token is None:   # 토큰이 있으면 내용이 더 있고, 토큰이 없으면 마지막임을 의미
            return
        params["nextToken"] = token