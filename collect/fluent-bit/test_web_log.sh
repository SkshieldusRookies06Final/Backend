#!/usr/bin/env bash
# G24-T-001 인수조건을 실제 Kafka 4.3.2(TLS) · Juice Shop · Fluent Bit으로 본다. AWS에는 닿지 않는다.
#   test_collect_web_log_arrives_within_5s
#   test_collect_web_no_ack_resends_after_broker_back (토픽까지. Elasticsearch 1건은 G24-T-002 뒤에 본다)
# 설정은 fluent-bit.conf를 그대로 쓴다. g24t-로 시작하는 컨테이너 · 볼륨 · 네트워크를 만들고 끝나면 지운다.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RT="${RUNTIME:-docker}"
LIMIT_MS=5000 # web_arrive_seconds
TOPIC=logs.raw.juice
"$RT" info >/dev/null 2>&1 || { echo "[중단] $RT 가 응답하지 않는다. RUNTIME=nerdctl처럼 준다"; exit 2; }
W="$(mktemp -d "$HERE/.g24t.XXXXXX")" # Docker가 볼 수 있는 곳이어야 해서 /tmp를 쓰지 않는다
RUN="g24t$(date +%s)"
BAD=0
clean() {
  "$RT" rm -f g24t-fb g24t-juice g24t-kafka >/dev/null 2>&1 || true
  "$RT" volume rm g24t-logs g24t-buffer >/dev/null 2>&1 || true
  "$RT" network rm g24t-net >/dev/null 2>&1 || true
}
trap 'clean; rm -rf "${W:?}"' EXIT
ok() { echo "PASS $*"; }
ng() { echo "FAIL $*"; BAD=1; }
kbin() { "$RT" exec g24t-kafka "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }
kwait() { for _ in $(seq 1 40); do kbin kafka-topics.sh --list >/dev/null 2>&1 && return; sleep 2; done; echo "[중단] Kafka가 뜨지 않는다"; "$RT" logs --tail 10 g24t-kafka; exit 2; }
dump() { kbin kafka-console-consumer.sh --topic "$TOPIC" --from-beginning --timeout-ms 8000 --property print.timestamp=true --property print.key=true 2>/dev/null || true; }
rows() { grep -- "$1" "$W/dump" || true; }
spots() { rows "$1" | grep -oE '"offset":[0-9]+' | sort -u | wc -l | tr -d ' '; }
req() { curl -s -m 5 -o /dev/null "http://127.0.0.1:$PORT/rest/products/search?q=$1"; }

echo "== 준비"
clean
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=g24t-ca -keyout "$W/ca.key" -out "$W/ca.pem" 2>/dev/null
# 이름이 맞지 않는 인증서로 시험한다. NLB 주소가 매일 바뀌는 클라우드와 같은 조건이다
openssl req -newkey rsa:2048 -nodes -subj /CN=kafka -keyout "$W/b.key" -out "$W/b.csr" 2>/dev/null
openssl x509 -req -days 2 -in "$W/b.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial -out "$W/b.crt" 2>/dev/null
openssl pkcs12 -export -name kafka -in "$W/b.crt" -inkey "$W/b.key" -passout pass:g24test -out "$W/keystore.p12"
chmod 644 "$W/keystore.p12" "$W/ca.pem"
"$RT" network create g24t-net >/dev/null
"$RT" volume create g24t-logs >/dev/null
"$RT" volume create g24t-buffer >/dev/null

"$RT" create --name g24t-juice --network g24t-net -p 127.0.0.1::3000 -v g24t-logs:/juice-shop/logs bkimminich/juice-shop:latest >/dev/null
"$RT" start g24t-juice >/dev/null
"$RT" create --name g24t-kafka --network g24t-net --hostname g24t-kafka \
  -e KAFKA_NODE_ID=1 -e KAFKA_PROCESS_ROLES=broker,controller \
  -e KAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092,EXTERNAL://0.0.0.0:5140,CONTROLLER://0.0.0.0:9093 \
  -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://localhost:9092,EXTERNAL://g24t-kafka:5140 \
  -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT,EXTERNAL:SSL \
  -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093 \
  -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=false \
  -e KAFKA_SSL_KEYSTORE_TYPE=PKCS12 -e KAFKA_SSL_KEYSTORE_LOCATION=/etc/kafka/secrets/keystore.p12 \
  -e KAFKA_SSL_KEYSTORE_PASSWORD=g24test -e KAFKA_SSL_KEY_PASSWORD=g24test -e KAFKA_SSL_CLIENT_AUTH=none \
  -e KAFKA_HEAP_OPTS="-Xms512m -Xmx512m" -v g24t-logs:/juice apache/kafka:4.3.2 >/dev/null
"$RT" cp "$W/keystore.p12" g24t-kafka:/etc/kafka/secrets/keystore.p12 >/dev/null
"$RT" start g24t-kafka >/dev/null
kwait
kbin kafka-topics.sh --create --topic "$TOPIC" --partitions 3 --replication-factor 1 \
  --config message.timestamp.type=LogAppendTime >/dev/null # 브로커가 받은 시각으로 잰다
PORT="$("$RT" port g24t-juice 3000 | head -n 1 | sed 's/.*://')"
for _ in $(seq 1 60); do req warm && break; sleep 2; done
req warm || { echo "[중단] Juice Shop이 응답하지 않는다"; exit 2; }

"$RT" create --name g24t-fb --network g24t-net --read-only --tmpfs /run/fluent-bit -e KAFKA_BROKERS=g24t-kafka:5140 \
  -v g24t-logs:/var/log/juice-shop:ro -v g24t-buffer:/var/lib/fluent-bit \
  -v "$HERE/fluent-bit.conf:/etc/fluent-bit/fluent-bit.conf:ro" -v "$W/ca.pem:/etc/fluent-bit/ca.pem:ro" \
  fluent/fluent-bit:5.2.1 -c /etc/fluent-bit/fluent-bit.conf >/dev/null
"$RT" start g24t-fb >/dev/null
sleep 8

echo "== test_collect_web_log_arrives_within_5s"
T0="$("$RT" exec g24t-kafka date +%s)000" # 도착 시각과 같은 시계로 잰다. 초 단위로 내려 실제보다 길게 나온다
req "${RUN}arrive"
sleep 6
dump > "$W/dump"
ROW="$(rows "${RUN}arrive" | head -n 1)"
if [ -z "$ROW" ]; then
  ng "도착하지 않았다"; "$RT" logs g24t-fb 2>&1 | grep -iE 'error|warn' | tail -n 5 || true
else
  T1="$(sed -E 's/^LogAppendTime:([0-9]+).*/\1/' <<< "$ROW")"
  [ "$((T1 - T0))" -le "$LIMIT_MS" ] && ok "$((T1 - T0))ms 만에 도착(TLS, 기준 ${LIMIT_MS}ms)" || ng "$((T1 - T0))ms 걸렸다"
  [ "$(awk -F'\t' '{print $2}' <<< "$ROW")" = null ] && ok "메시지 키 없음" || ng "메시지 키가 있다"
  [ "$(rows "${RUN}arrive" | wc -l | tr -d ' ')" = 1 ] && ok "1건" || ng "1건이 아니다"
fi

echo "== test_collect_web_no_ack_resends_after_broker_back"
"$RT" stop g24t-kafka >/dev/null
req "${RUN}down1"
sleep 5
"$RT" restart g24t-fb >/dev/null # 꺼진 사이 다시 떠도 잃지 않는지까지 본다
sleep 5
req "${RUN}down2"
sleep 3
"$RT" start g24t-kafka >/dev/null
kwait
sleep 20
dump > "$W/dump"
for k in down1 down2 arrive; do
  N="$(rows "${RUN}$k" | wc -l | tr -d ' ')"
  [ "$N" -ge 1 ] && [ "$(spots "${RUN}$k")" = 1 ] && ok "$k: ${N}건, 오프셋은 하나(식별자 하나)" || ng "$k: ${N}건, 오프셋 $(spots "${RUN}$k")개"
done

echo "== 같은 내용의 두 줄은 오프셋이 다르다(G24-T-002의 재료)"
"$RT" exec -u 0 g24t-kafka sh -c "L='::ffff:203.0.113.7 - - [30/Dec/2026:01:00:00 +0000] \"GET /${RUN}same HTTP/1.1\" 200 1 \"-\" \"t\"'; printf '%s\n%s\n' \"\$L\" \"\$L\" > /juice/access.log.same"
sleep 6
dump > "$W/dump"
[ "$(spots "${RUN}same")" = 2 ] && ok "두 줄, 오프셋 둘" || ng "오프셋 $(spots "${RUN}same")개"

echo
[ "$BAD" = 0 ] && echo "모두 통과" || { echo "실패한 항목이 있다. Fluent Bit 로그:"; "$RT" logs --tail 15 g24t-fb 2>&1; }
exit "$BAD"
