# Python에서 Kafka를 쓰게 해 주는 라이브러리
# sender.py -> confluent_kafka -> kafka 브로커
from confluent_kafka import Producer    

import time
import logging

SEND_TIMEOUT_SECONDS = 30   # 한 묶음을 보낸 뒤 브로커의 확인을 기다리는 시간
RETRY_FIRST_SECONDS = 1    # 처음 다시 보내기 전에 기다리는 시간으로, 두 배씩 늘어남
RETRY_MAX_SECONDS = 60  # RETRY_FIRST_SECONDS의 최대값
ALARM_SECONDS = 5 * 60  # 이 시간 동안 확인이 없으면 로그에 no_ack_alarm 넣음

logger = logging.getLogger(__name__)

# 프로듀서 설정 딕셔너리를 만드는 함수
def producer_config(bootstrap_servers, batch_max_bytes, ca_path=None):
    config = {
        "bootstrap.servers" : bootstrap_servers,    # 처음 Kafka 접속 주소
        "acks" : "all", # 복제본을 가진 정상 상태인 브로커들이 메시지를 저장했는지 확인하기
        "enable.idempotence" : True,    # 두 번 저장되지 않게 멱등성 옵션 설정
        "delivery.timeout.ms" : SEND_TIMEOUT_SECONDS * 1000,    # 브로커 확인 대기 시간 설정(ms)
        "message.max.bytes" : batch_max_bytes,    # 한 요청(묶음) 크기 상한 -> collect_batch_max_bytes
    }

    if ca_path:    # 인증서 경로가 있으면 TLS
        config["security.protocol"] = "SSL"
        config["ssl.ca.location"] = ca_path
        # ssl.ca.location에 저장된 인증서만 믿고, 주소 이름은 추가로 검사하지 않음(G-03에서 명세)
        config["ssl.endpoint.identification.algorithm"] = "none"
    return config

# Kafka 브로커로 메시지를 보내는 프로듀서를 제작하는 함수
def create_producer(bootstrap_servers, batch_max_bytes, ca_path=None):
    return Producer(producer_config(bootstrap_servers, batch_max_bytes, ca_path))

# 로그 묶음을 Kafka 브로커로 보내고, 모두 저장 되었는지 확인하는 함수
def send_batch(producer, topic, messages):
    failed = False    # 브로커에 저장 실패 여부

    # on_delivery 함수는 kafka 라이브러리가 부르는 함수이고, 라이브러리는 err, msg 두 개의 인자가 필요
    # msg를 사용하지 않아도 정의 되어야 함
    def on_delivery(err, msg):  
        nonlocal failed # 함수 바깥의 failed 변수 사용을 위한 선언
        if err is not None:
            failed = True    # 브로커에 저장 실패 시 실패 여부를 True로 설정

    # 메시지 하나씩 producer의 대기 줄에 넣음
    for message in messages:
        producer.produce(topic, value=message, on_delivery=on_delivery)

    producer.flush()  # 대기 메시지를 모두 flush하고 모든 메시지의 on_delivery결과가 다 나올 때까지 대기 
    return not failed    # 실패가 없으면 True 반환

# kafka 브로커가 묶음을 모두 저장할 때까지 같은 묶음을 재전송하는 함수
def send_until_acked(producer, topic, messages):
    wait_seconds = RETRY_FIRST_SECONDS    # 재전송까지 기다리는 시간
    started_at = time.monotonic()   # 이 묶음을 처음 보내기 시작한 시각
    alarmed = False # 로그에 no_ack_alarm을 남겼는지 여부

    while not send_batch(producer, topic, messages):    # send_batch가 True를 반환할 때까지 반복
        # 재전송할 때마다 Warn 발생
        logger.warning("브로커 확인이 없어 재전송",
            extra = {"fields": {
                "type" : "retry",
                "topic" : topic,
                "message_count" : len(messages),
                "wait_seconds" : wait_seconds, 
            }})

        no_ack_seconds = time.monotonic() - started_at
        if not alarmed and no_ack_seconds >= ALARM_SECONDS:
            # ALARM_SECONDS가 지나도록 확인이 없으면 Warn 발생
            logger.warning("브로커 확인이 계속 없음",
                extra = {"fields" : {
                    "type" : "no_ack_alarm",
                    "topic" : topic,
                    "message_count" : len(messages),
                    "no_ack_seconds" : int(no_ack_seconds),
                }})
            alarmed = True
            
        time.sleep(wait_seconds)    # 바로 보내지 않고 wait_seconds만큼 기다림
        wait_seconds = min(wait_seconds * 2, RETRY_MAX_SECONDS)    # wait_seconds를 두 배로 늘리되, 최대값은 RETRY_MAX_SECONDS

