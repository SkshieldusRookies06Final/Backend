import logging

from botocore.exceptions import BotoCoreError, ClientError

from collector_agent.checkpoint import send_and_save
from collector_agent.log_groups import read_batches

logger = logging.getLogger(__name__)

# 로그 그룹 하나에서 새 로그를 읽어 Kafka로 보내고, 그 소스의 체크포인트를 갱신하는 함수
def poll_once(logs_client, producer, source, checkpoint, checkpoint_path):
    record = checkpoint.get(source["name"]) # 타겟 source의 체크포인트 꺼내기 / 처음이면 None

    try:
        for batch in read_batches(logs_client, source["log_group"], record):
            # batch를 보내고 체크포인트에 저장
            send_and_save(producer, source["topic"], source["name"], batch, checkpoint, checkpoint_path)

    except (BotoCoreError, ClientError) as e:
        logger.warning("로그 그룹 조회 실패, 다음 주기에 다시 읽음",
            extra = {"fields": {
                "type" : "fetch_failed",
                "source" : source["name"],
                "error" : str(e),   # error 객체 자체로는 JSON으로 변경 불가하므로 str 형식 이용
            }})

        