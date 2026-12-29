# 알림 서비스 — 운영 메모

정본은 문서 레포의 `docs/spec/G-07_AlertFeed.md`다. 여기에는 띄우는 법과 사람이 손으로 하는 일만 적는다.

## 두 가지로 띄운다(ADR-176)

| 무엇 | 켜는 법 | 개수 |
|---|---|---|
| 목록 · 요약 · 스트림 API | 기본값(`ALERT_SAVE_ENABLED` 없음) | 여럿이어도 된다 |
| 알림 처리 작업 — `alerts.new` → PostgreSQL | `ALERT_SAVE_ENABLED=true` · 연결 풀 1(`SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE=1`) | 하나. 배포는 `Recreate` |

- 로컬 컴포즈의 `alert-save`가 알림 처리 작업이다(`infra/docker-compose.yml`).
- 소비자 그룹은 `alert-save`다. 메시지 하나를 끝낸 뒤(저장 · 중복 · DLQ)에만 오프셋을 커밋한다. 다시 띄우면 커밋한 다음 메시지부터 읽는다.
- 저장이 실패하면 1 · 2 · 4초 뒤에 다시 시도한다(`alert_save_retry`). 그래도 실패하면 정규화 후 DLQ(`logs.dlq.post-normalize`)로 보내고 다음 메시지로 간다.
- 로그: 메시지마다 결과(저장 · 중복 · DLQ)는 Info, 다시 시도는 Warn, DLQ로 보낼 때는 Error다.

## DLQ로 간 알림을 다시 넣기

다시 넣는 것은 사유가 `ALERT_SAVE_FAILED`인 메시지뿐이다. `ALERT_INVALID`는 다시 넣어도 또 DLQ로 간다. 그 메시지를 만든 탐지 작업(G-06)을 고친다.

1. 원인을 푼다(예: PostgreSQL이 내려가 있었다 · 권한이 빠졌다). 알림 처리 작업의 Error 로그에 실패한 까닭이 있다.
2. DLQ에서 알림 저장 단계의 `ALERT_SAVE_FAILED`를 찾는다.

   ```sh
   docker compose -f infra/docker-compose.yml --env-file .env exec kafka \
     /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server kafka:9092 \
     --topic logs.dlq.post-normalize --from-beginning --timeout-ms 10000 \
     | grep '"stage":"alert_save","reason":"ALERT_SAVE_FAILED"'
   ```

3. 메시지의 `original`(문자열)을 꺼내 `alerts.new`에 그대로 넣는다. 한 줄에 하나다.

   ```sh
   # 위 결과를 dlq.jsonl에 저장했다면
   jq -r '.original' dlq.jsonl | docker compose -f infra/docker-compose.yml --env-file .env exec -T kafka \
     /opt/kafka/bin/kafka-console-producer.sh --bootstrap-server kafka:9092 --topic alerts.new
   ```

4. 알림 처리 작업의 Info 로그에서 결과를 본다. 저장된 적이 없는 탐지 결과면 `결과=저장`, 이미 저장된 것이면 `detection_id`로 걸러져 `결과=중복`이다.

- 콘솔 생산자는 키 없이 넣는다. 알림 처리 작업은 키를 쓰지 않으므로 저장에는 상관없다.
- 클라우드에서는 같은 명령을 Kafka 파드 안에서 돌린다(G-03).
