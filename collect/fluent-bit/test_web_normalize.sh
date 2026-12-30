#!/usr/bin/env bash
# G24-T-002 인수조건을 실제 Juice Shop · Fluent Bit · Kafka 4.3.2 · NiFi 2.13.0으로 본다. AWS에는 닿지 않는다.
#   test_collect_web_same_line_twice_is_two_events
# 저장소의 fluent-bit.conf와 normalize.json을 그대로 쓴다. g24n-으로 시작하는 것을 만들고 끝나면 지운다.
# 데이터 보강(G-04c)이 들어온 흐름은 PostgreSQL · Redis가 있어야 떠서 이 시험으로 볼 수 없다. 그때는 컴포즈에서 본다.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RT="${RUNTIME:-docker}"
NIFI_PORT="${NIFI_PORT:-18443}"
PY="$(command -v python3 || command -v python)"
"$RT" info >/dev/null 2>&1 || { echo "[중단] $RT 가 응답하지 않는다. RUNTIME=nerdctl처럼 준다"; exit 2; }
W="$(mktemp -d "$HERE/.g24n.XXXXXX")" # Docker가 볼 수 있는 곳이어야 해서 /tmp를 쓰지 않는다
RUN="g24n$(date +%s)"
clean() {
  "$RT" rm -f g24n-nifi g24n-fb g24n-juice g24n-kafka >/dev/null 2>&1 || true
  "$RT" volume rm g24n-logs g24n-buffer >/dev/null 2>&1 || true
  "$RT" network rm g24n-net >/dev/null 2>&1 || true
}
trap 'clean; rm -rf "${W:?}"' EXIT
kbin() { "$RT" exec g24n-kafka "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }
read_topic() { kbin kafka-console-consumer.sh --topic "$1" --from-beginning --timeout-ms 8000 2>/dev/null || true; }

echo "== 준비"
clean
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=g24n-ca -keyout "$W/ca.key" -out "$W/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=kafka -keyout "$W/b.key" -out "$W/b.csr" 2>/dev/null
openssl x509 -req -days 2 -in "$W/b.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial -out "$W/b.crt" 2>/dev/null
openssl pkcs12 -export -name kafka -in "$W/b.crt" -inkey "$W/b.key" -passout pass:g24test -out "$W/keystore.p12"
chmod 644 "$W/keystore.p12" "$W/ca.pem"
"$RT" network create g24n-net >/dev/null
"$RT" volume create g24n-logs >/dev/null
"$RT" volume create g24n-buffer >/dev/null

"$RT" create --name g24n-juice --network g24n-net -p 127.0.0.1::3000 -v g24n-logs:/juice-shop/logs bkimminich/juice-shop:latest >/dev/null
"$RT" start g24n-juice >/dev/null
# kafka:29092는 normalize.json의 기본 주소다
"$RT" create --name g24n-kafka --network g24n-net --hostname g24n-kafka --network-alias kafka \
  -e KAFKA_NODE_ID=1 -e KAFKA_PROCESS_ROLES=broker,controller \
  -e KAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092,INTERNAL://0.0.0.0:29092,EXTERNAL://0.0.0.0:5140,CONTROLLER://0.0.0.0:9093 \
  -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://localhost:9092,INTERNAL://kafka:29092,EXTERNAL://g24n-kafka:5140 \
  -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT,INTERNAL:PLAINTEXT,EXTERNAL:SSL \
  -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093 \
  -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=false \
  -e KAFKA_SSL_KEYSTORE_TYPE=PKCS12 -e KAFKA_SSL_KEYSTORE_LOCATION=/etc/kafka/secrets/keystore.p12 \
  -e KAFKA_SSL_KEYSTORE_PASSWORD=g24test -e KAFKA_SSL_KEY_PASSWORD=g24test -e KAFKA_SSL_CLIENT_AUTH=none \
  -e KAFKA_HEAP_OPTS="-Xms512m -Xmx512m" -v g24n-logs:/juice apache/kafka:4.3.2 >/dev/null
"$RT" cp "$W/keystore.p12" g24n-kafka:/etc/kafka/secrets/keystore.p12 >/dev/null
"$RT" start g24n-kafka >/dev/null
for i in $(seq 1 41); do
  kbin kafka-topics.sh --list >/dev/null 2>&1 && break
  [ "$i" -le 40 ] || { echo "[중단] Kafka가 뜨지 않는다"; "$RT" logs --tail 10 g24n-kafka; exit 2; }
  sleep 2
done
for t in logs.raw.trail logs.raw.waf logs.raw.juice logs.normalized logs.dlq.pre-normalize; do
  kbin kafka-topics.sh --create --topic "$t" --partitions 3 --replication-factor 1 >/dev/null
done

echo "== NiFi에 normalize.json 올리기(몇 분 걸린다)"
NIFI_PASSWORD="$(openssl rand -hex 16)"
export NIFI_PASSWORD
"$RT" run -d --name g24n-nifi --network g24n-net -p "127.0.0.1:$NIFI_PORT:8443" \
  -e NIFI_WEB_HTTPS_PORT=8443 -e "NIFI_WEB_PROXY_HOST=127.0.0.1:$NIFI_PORT" -e NIFI_JVM_HEAP_MAX=1g \
  -e SINGLE_USER_CREDENTIALS_USERNAME=admin -e SINGLE_USER_CREDENTIALS_PASSWORD="$NIFI_PASSWORD" apache/nifi:2.13.0 >/dev/null
"$PY" - "https://127.0.0.1:$NIFI_PORT/nifi-api" "$HERE/../nifi/flows/default/normalize.json" <<'PY' || { echo "[중단] 흐름을 올리지 못했다"; "$RT" logs --tail 15 g24n-nifi; exit 2; }
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base, path = sys.argv[1:3]
ctx = ssl._create_unverified_context() # 시험용 NiFi가 스스로 만든 인증서다
token = None


def call(method, url, body=None, kind="application/json"):
    headers = {"Content-Type": kind}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = body if body is None or isinstance(body, bytes) else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(base + url, data, headers, method=method), context=ctx, timeout=60) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {url} -> {e.code} {e.read().decode()[:300]}")


login = urllib.parse.urlencode({"username": "admin", "password": os.environ["NIFI_PASSWORD"]}).encode()
for i in range(72):
    try:
        token = call("POST", "/access/token", login, "application/x-www-form-urlencoded")
        break
    except (OSError, RuntimeError) as e:
        last = e
        time.sleep(5)
else:
    sys.exit(f"NiFi가 6분 안에 뜨지 않았다: {last}")

mark = "g24n" + str(time.time_ns())
fields = {"groupName": "normalize", "positionX": "0", "positionY": "0", "clientId": mark, "disconnectedNodeAcknowledged": "false"}
form = "".join(f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items())
form += f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="normalize.json"\r\nContent-Type: application/json\r\n\r\n'
body = form.encode() + open(path, "rb").read() + f"\r\n--{mark}--\r\n".encode()
pg = json.loads(call("POST", "/process-groups/root/process-groups/upload", body, "multipart/form-data; boundary=" + mark))["id"]

call("PUT", f"/flow/process-groups/{pg}/controller-services", {"id": pg, "state": "ENABLED", "disconnectedNodeAcknowledged": False})
for i in range(60):
    found = json.loads(call("GET", f"/flow/process-groups/{pg}/controller-services"))["controllerServices"]
    if found and all(s["component"]["state"] == "ENABLED" for s in found):
        break
    time.sleep(2)
else:
    sys.exit("컨트롤러 서비스가 켜지지 않는다")
bad = []
for i in range(30): # 검사가 끝날 때까지 VALIDATING이다
    procs = [p["component"] for p in json.loads(call("GET", f"/process-groups/{pg}/processors"))["processors"]]
    bad = [(p["name"], p.get("validationErrors")) for p in procs if p["validationStatus"] != "VALID"]
    if not bad:
        break
    time.sleep(2)
if bad:
    sys.exit(f"설정이 잘못된 처리기가 있다: {bad}")
call("PUT", f"/flow/process-groups/{pg}", {"id": pg, "state": "RUNNING", "disconnectedNodeAcknowledged": False})
print(f"  처리기 {len(procs)}개 시작")
PY

PORT="$("$RT" port g24n-juice 3000 | head -n 1 | sed 's/.*://')"
for i in $(seq 1 61); do
  curl -s -m 5 -o /dev/null "http://127.0.0.1:$PORT/" && break
  [ "$i" -le 60 ] || { echo "[중단] Juice Shop이 응답하지 않는다"; exit 2; }
  sleep 2
done
"$RT" create --name g24n-fb --network g24n-net --read-only --tmpfs /run/fluent-bit -e KAFKA_BROKERS=g24n-kafka:5140 \
  -v g24n-logs:/var/log/juice-shop:ro -v g24n-buffer:/var/lib/fluent-bit \
  -v "$HERE/fluent-bit.conf:/etc/fluent-bit/fluent-bit.conf:ro" -v "$W/ca.pem:/etc/fluent-bit/ca.pem:ro" \
  fluent/fluent-bit:5.2.1 -c /etc/fluent-bit/fluent-bit.conf >/dev/null
"$RT" start g24n-fb >/dev/null
sleep 8

echo "== 로그 만들기: 같은 줄 둘 · 틀린 로그인 · 다른 주소의 401"
"$RT" exec -u 0 g24n-kafka sh -c "L='::ffff:203.0.113.7 - - [30/Dec/2026:01:00:00 +0000] \"GET /${RUN}same HTTP/1.1\" 200 1 \"-\" \"t\"'; printf '%s\n%s\n' \"\$L\" \"\$L\" > /juice/access.log.same"
LOGIN="$(curl -s -m 10 -o /dev/null -w '%{http_code}' -A "${RUN}login" -H 'Content-Type: application/json' \
  -d '{"email":"nobody@example.com","password":"wrong"}' "http://127.0.0.1:$PORT/rest/user/login")"
OTHER="$(curl -s -m 10 -o /dev/null -w '%{http_code}' -A "${RUN}other" "http://127.0.0.1:$PORT/api/Users")"
[ "$LOGIN $OTHER" = "401 401" ] || { echo "[중단] Juice Shop의 응답이 401이 아니다: 로그인 $LOGIN · 다른 주소 $OTHER"; exit 2; }
sleep 15
"$RT" stop g24n-fb >/dev/null
"$RT" rm g24n-fb >/dev/null # 다시 읽게 해서 같은 줄이 두 번 들어와도 식별자가 같은지 본다
"$RT" run -d --name g24n-fb --network g24n-net --read-only --tmpfs /run/fluent-bit -e KAFKA_BROKERS=g24n-kafka:5140 \
  -v g24n-logs:/var/log/juice-shop:ro -v g24n-buffer:/var/lib/fluent-bit \
  -v "$HERE/fluent-bit.conf:/etc/fluent-bit/fluent-bit.conf:ro" -v "$W/ca.pem:/etc/fluent-bit/ca.pem:ro" \
  fluent/fluent-bit:5.2.1 -c /etc/fluent-bit/fluent-bit.conf >/dev/null
sleep 20
read_topic logs.raw.juice > "$W/raw"
read_topic logs.normalized > "$W/events"
read_topic logs.dlq.pre-normalize > "$W/dlq"

echo "== test_collect_web_same_line_twice_is_two_events"
"$PY" "$HERE/check_web_events.py" "$RUN" "$W/raw" "$W/events" "$W/dlq" "$HERE/../../seams/event-schema.json" \
  || { echo "실패한 항목이 있다. NiFi 로그:"; "$RT" exec g24n-nifi sh -c "grep -E 'ERROR|WARN' logs/nifi-app.log | tail -15"; exit 1; }
