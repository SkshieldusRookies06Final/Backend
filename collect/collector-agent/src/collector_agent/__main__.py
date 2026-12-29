import logging
import time
import threading
import sys

from botocore.exceptions import BotoCoreError, ClientError

from collector_agent.checkpoint import load_checkpoint, send_and_save
from collector_agent.log_groups import create_logs_client, read_batches
from collector_agent.config import load_config, check_local_endpoint
from collector_agent.sender import create_producer
from collector_agent.log_config import setup_logging

logger = logging.getLogger(__name__)

POLL_SECONDS = 5    # 로그 그룹을 조회하는 주기(collect_poll_seconds)
COUNT_LOG_SECONDS = 60  # 로그 소스별 건수를 INFO 로그로 남기는 주기(collect_count_log_seconds)

count_lock = threading.Lock()   # count수를 동시에 바꾸지 않게 하는 lock

# 로그 그룹 하나에서 새 로그를 읽어 Kafka로 보내고, 그 소스의 체크포인트를 갱신하는 함수
def poll_once(logs_client, producer, source, checkpoint, checkpoint_path, count):
    record = checkpoint.get(source["name"]) # 타겟 source의 체크포인트 꺼내기 / 처음이면 None

    try:
        for batch in read_batches(logs_client, source["log_group"], record):
            with count_lock:
                count["pending"] = len(batch)

            # batch를 보내고 체크포인트에 저장
            send_and_save(producer, source["topic"], source["name"], batch, checkpoint, checkpoint_path)

            with count_lock:
                count["sent"] += len(batch)
                count["pending"] = 0

    except (BotoCoreError, ClientError) as e:
        logger.warning("로그 그룹 조회 실패, 다음 주기에 다시 읽음",
            extra = {"fields": {
                "type" : "fetch_failed",
                "source" : source["name"],
                "error" : str(e),   # error 객체 자체로는 JSON으로 변경 불가하므로 str 형식 이용
            }})

# 로그 소스 하나를 POLL_SECONDS마다 계속 조회하는 함수, 소스마다 스레드 하나가 수행
def run_source(logs_client, producer, source, checkpoint, checkpoint_path, count):
    while True:
        poll_once(logs_client, producer, source, checkpoint, checkpoint_path, count)   # 새 로그를 읽어 Kafka로 전송
        time.sleep(POLL_SECONDS)    # 다음 조회까지 대기

# 로그 소스별 보낸 수, 못 보낸 수를 INFO 레벨 로그로 남기는 함수
def log_counts(counts):
    for name, count in counts.items():
        with count_lock:
            sent = count["sent"]    # 보낸 수
            pending = count["pending"]  # 확인을 기다리거나 재전송 중인 건수
            count["sent"] = 0

        logger.info("로그 소스별 전송 건수",
            extra = {"fields" : {
                "type" : "count",
                "source" : name,
                "sent" : sent,
                "pending" : pending,
            }})

def main(config_path):
    setup_logging() # 초기 logging 설정
    config = load_config(config_path)   # 설정 파일 읽기
    check_local_endpoint(config)    # 로컬인데 AWS 주소가 LocalStack이 아니면 여기서 멈춤

    kafka = config["kafka"]
    checkpoint = load_checkpoint(config["checkpoint_path"]) # 체크포인트 읽기

    threads = []
    counts = {} # {소스 이름 : {"sent" : 0, "pending" : 0}} 형태의 딕셔너리

    # 로그 소스마다 producer 따로 제작
    for source in config["sources"]:
        producer = create_producer(kafka["bootstrap_servers"], kafka["batch_max_bytes"], kafka.get("ca_path"))
        logs_client = create_logs_client(config["aws"]) # AWS 클라이언트 생성
        count = {"sent" : 0, "pending" : 0}
        counts[source["name"]] = count

        t = threading.Thread(
            target=run_source,  # 이 스레드가 수행할 함수
            args=(logs_client, producer, source, checkpoint, config["checkpoint_path"], count),
            name=source["name"],    # 스레드 이름을 소스 이름으로 설정
            daemon=True,    # main이 끝나면 스레드도 같이 끝남
        )
        t.start()
        threads.append(t)

    last_count_time = time.monotonic()  # 마지막으로 count 로그를 남긴 시각

    # 스레드가 하나라도 죽으면 반복을 끝냄
    while all(t.is_alive() for t in threads):
        time.sleep(1)
        # COUNT_LOG_SECONDS가 지났으면 카운트를 count 로그를 남겨야함
        if time.monotonic() - last_count_time >= COUNT_LOG_SECONDS:
            log_counts(counts)
            last_count_time = time.monotonic()  
    sys.exit(1) # 비정상 종료로 끝내 systemd가 다시 띄우도록 함

if __name__ == "__main__":
    main(sys.argv[1])