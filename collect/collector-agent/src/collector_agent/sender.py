# Python에서 Kafka를 쓰게 해 주는 라이브러리
# sender.py -> confluent_kafka -> kafka 브로커
from confluent_kafka import Producer    

SEND_TIMEOUT_SECONDS = 30   # 한 묶음을 보낸 뒤 브로커의 확인을 기다리는 시간

# Kafka 브로커로 메시지를 보내는 프로듀서를 제작하는 함수
def create_producer(bootstrap_servers):
    return Producer({
        "bootstrap.servers" : bootstrap_servers,    # 처음 Kafka 접속 주소
        "acks" : "all",    # 복제본을 가진 정상 상태인 브로커들이 메시지를 저장했는지 확인하기
        "enable.idempotence" : True,    # 두 번 저장되지 않게 멱등성 옵션 설정
        "delivery.timeout.ms" : SEND_TIMEOUT_SECONDS * 1000    # 브로커 확인 대기 시간 설정(ms)
    })