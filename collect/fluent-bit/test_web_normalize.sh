#!/usr/bin/env bash
# G24-T-002 인수조건을 실제 Juice Shop · Fluent Bit · Kafka 4.3.2 · NiFi 2.13.0으로 본다. AWS에는 닿지 않는다.
#   test_collect_web_same_line_twice_is_two_events
#   test_collect_web_no_ack_resends_after_broker_back  LOAD=1을 줄 때만. Elasticsearch 7.10에 1건인지까지 본다
# 저장소의 fluent-bit.conf와 normalize.json을 그대로 쓴다. g24n-으로 시작하는 것을 만들고 끝나면 지운다.
# 정규화 흐름에 데이터 보강(G-04c)이 있으면 PostgreSQL 17 · Redis 8.2도 띄우고 자산 · 국가가 붙는지 본다.
#   JDBC 드라이버는 Maven Central에서 받는다. 받을 수 없는 곳이면 JDBC_JAR=<경로>를 준다
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RT="${RUNTIME:-docker}"
NIFI_PORT="${NIFI_PORT:-18443}"
LOAD="${LOAD:-0}"
# 적재 흐름과 색인 틀(G-05a). develop에 들어오기 전에는 꺼낸 파일의 경로를 준다
LOAD_FLOW="${LOAD_FLOW:-$HERE/../nifi/flows/default/load.json}"
ES_TEMPLATE="${ES_TEMPLATE:-$HERE/../elasticsearch/events-template.json}"
NORMALIZE="$HERE/../nifi/flows/default/normalize.json"
ENRICH=0
if grep -Eq '"name" ?: ?"Enrich"' "$NORMALIZE"; then ENRICH=1; fi
unset NIFI_DB_PASSWORD # 아래에서 시험용으로 만든다
PY="$(command -v python3 || command -v python)"
"$RT" info >/dev/null 2>&1 || { echo "[중단] $RT 가 응답하지 않는다. RUNTIME=nerdctl처럼 준다"; exit 2; }
if [ "$LOAD" = 1 ] && { [ ! -f "$LOAD_FLOW" ] || [ ! -f "$ES_TEMPLATE" ]; }; then echo "[중단] 적재 흐름이나 색인 틀이 없다. LOAD_FLOW · ES_TEMPLATE을 준다"; exit 2; fi
W="$(mktemp -d "$HERE/.g24n.XXXXXX")" # Docker가 볼 수 있는 곳이어야 해서 /tmp를 쓰지 않는다
RUN="g24n$(date +%s)"
clean() {
  "$RT" rm -fv g24n-nifi g24n-fb g24n-juice g24n-kafka g24n-es g24n-pg g24n-redis >/dev/null 2>&1 || true
  "$RT" volume rm g24n-logs g24n-buffer >/dev/null 2>&1 || true
  "$RT" network rm g24n-net >/dev/null 2>&1 || true
}
trap 'clean; rm -rf "${W:?}"' EXIT
kbin() { "$RT" exec g24n-kafka "/opt/kafka/bin/$1" --bootstrap-server localhost:9092 "${@:2}"; }
kwait() {
  local i
  for i in $(seq 1 41); do
    kbin kafka-topics.sh --list >/dev/null 2>&1 && return
    [ "$i" -le 40 ] || { echo "[중단] Kafka가 뜨지 않는다"; "$RT" logs --tail 10 g24n-kafka; exit 2; }
    sleep 2
  done
}
fluent_bit() {
  "$RT" run -d --name g24n-fb --network g24n-net --read-only --tmpfs /run/fluent-bit -e KAFKA_BROKERS=g24n-kafka:5140 \
    -v g24n-logs:/var/log/juice-shop:ro -v g24n-buffer:/var/lib/fluent-bit \
    -v "$HERE/fluent-bit.conf:/etc/fluent-bit/fluent-bit.conf:ro" -v "$W/ca.pem:/etc/fluent-bit/ca.pem:ro" \
    fluent/fluent-bit:5.2.1 -c /etc/fluent-bit/fluent-bit.conf >/dev/null
}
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
kwait
for t in logs.raw.trail logs.raw.waf logs.raw.juice logs.normalized logs.dlq.pre-normalize; do
  kbin kafka-topics.sh --create --topic "$t" --partitions 3 --replication-factor 1 >/dev/null
done

NIFI_ARGS=()
if [ "$ENRICH" = 1 ]; then
  echo "== 데이터 보강에 쓰는 PostgreSQL · Redis"
  mkdir "$W/drivers"
  JAR="$W/drivers/postgresql-42.7.15.jar" # normalize.json이 찾는 이름
  if [ -n "${JDBC_JAR:-}" ]; then cp "$JDBC_JAR" "$JAR"; else
    curl -fsSL -m 60 -o "$JAR" https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.15/postgresql-42.7.15.jar \
      || { echo "[중단] JDBC 드라이버를 받지 못했다. JDBC_JAR=<경로>를 준다"; exit 2; }
  fi
  # G-03의 NiFi 이미지가 대조하는 값과 같다
  [ "$("$PY" -c 'import hashlib, sys; print(hashlib.sha1(open(sys.argv[1], "rb").read()).hexdigest())' "$JAR")" = b914f940d45e3a661e9faab38b0091f432b65c27 ] \
    || { echo "[중단] JDBC 드라이버의 해시가 다르다"; exit 2; }
  chmod 755 "$W/drivers"; chmod 644 "$JAR"
  NIFI_ARGS=(-v "$W/drivers:/opt/nifi/nifi-current/drivers:ro")
  NIFI_DB_PASSWORD="$(openssl rand -hex 16)"
  export NIFI_DB_PASSWORD
  # postgres:5432 · redis:6379는 normalize.json의 기본 주소다. 저장소의 초기화 파일을 그대로 쓴다
  "$RT" run -d --name g24n-pg --network g24n-net --network-alias postgres -v "$HERE/../../data/postgres-init:/docker-entrypoint-initdb.d:ro" \
    -e POSTGRES_USER=zerolog -e POSTGRES_DB=zerolog -e "POSTGRES_PASSWORD=$NIFI_DB_PASSWORD" -e "NIFI_DB_PASSWORD=$NIFI_DB_PASSWORD" \
    -e "AUTH_DB_PASSWORD=$NIFI_DB_PASSWORD" -e "DETECT_DB_PASSWORD=$NIFI_DB_PASSWORD" -e "ALERT_DB_PASSWORD=$NIFI_DB_PASSWORD" \
    -e "REPORT_DB_PASSWORD=$NIFI_DB_PASSWORD" -e "ML_EXPORT_DB_PASSWORD=$NIFI_DB_PASSWORD" postgres:17-alpine >/dev/null
  "$RT" run -d --name g24n-redis --network g24n-net --network-alias redis redis:8.2 redis-server --appendonly no --save "" >/dev/null
  for i in $(seq 1 61); do
    "$RT" exec g24n-pg pg_isready -q -h 127.0.0.1 -U zerolog && break # 초기화가 끝나야 TCP가 열린다
    [ "$i" -le 60 ] || { echo "[중단] PostgreSQL이 뜨지 않는다"; "$RT" logs --tail 15 g24n-pg; exit 2; }
    sleep 2
  done
  # juice-shop 자산이 초기 데이터에 없으면(G-04) 시험용으로 넣는다. 203.0.113.0/24는 문서용 주소라 국가를 정해 둔다
  "$RT" exec g24n-pg psql -q -v ON_ERROR_STOP=1 -U zerolog -d zerolog \
    -c "INSERT INTO enrich.assets (host_value, asset_name, asset_criticality) VALUES ('juice-shop', 'Juice Shop', 'high') ON CONFLICT DO NOTHING" \
    -c "DELETE FROM enrich.geoip WHERE network && '203.0.113.0/24'" \
    -c "INSERT INTO enrich.geoip (network, country_code) VALUES ('203.0.113.0/24', 'KR')" \
    || { echo "[중단] 시험 데이터를 넣지 못했다"; "$RT" logs --tail 15 g24n-pg; exit 2; }
fi

FLOWS=("$NORMALIZE")
if [ "$LOAD" = 1 ]; then
  FLOWS+=("$LOAD_FLOW")
  # elasticsearch:9200은 load.json의 기본 주소다
  "$RT" run -d --name g24n-es --network g24n-net --network-alias elasticsearch -p 127.0.0.1::9200 \
    -e discovery.type=single-node -e ES_JAVA_OPTS="-Xms512m -Xmx512m" -e cluster.routing.allocation.disk.threshold_enabled=false \
    docker.elastic.co/elasticsearch/elasticsearch-oss:7.10.0 >/dev/null
  ES="http://127.0.0.1:$("$RT" port g24n-es 9200 | head -n 1 | sed 's/.*://')"
  for i in $(seq 1 61); do
    curl -sf -m 5 -o /dev/null "$ES/_cluster/health" && break
    [ "$i" -le 60 ] || { echo "[중단] Elasticsearch가 뜨지 않는다"; "$RT" logs --tail 10 g24n-es; exit 2; }
    sleep 2
  done
  curl -sf -m 10 -o /dev/null -X PUT "$ES/_index_template/events" -H 'Content-Type: application/json' --data-binary "@$ES_TEMPLATE" \
    || { echo "[중단] 색인 틀을 넣지 못했다"; exit 2; }
fi

echo "== NiFi에 흐름 올리기(몇 분 걸린다)"
NIFI_PASSWORD="$(openssl rand -hex 16)"
export NIFI_PASSWORD
"$RT" run -d --name g24n-nifi --network g24n-net ${NIFI_ARGS[@]+"${NIFI_ARGS[@]}"} -p "127.0.0.1:$NIFI_PORT:8443" \
  -e NIFI_WEB_HTTPS_PORT=8443 -e "NIFI_WEB_PROXY_HOST=127.0.0.1:$NIFI_PORT" -e NIFI_JVM_HEAP_MAX=1g \
  -e SINGLE_USER_CREDENTIALS_USERNAME=admin -e SINGLE_USER_CREDENTIALS_PASSWORD="$NIFI_PASSWORD" apache/nifi:2.13.0 >/dev/null
"$PY" - "https://127.0.0.1:$NIFI_PORT/nifi-api" "${FLOWS[@]}" <<'PY' || { echo "[중단] 흐름을 올리지 못했다"; "$RT" logs --tail 15 g24n-nifi; exit 2; }
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base, paths = sys.argv[1], sys.argv[2:]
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

for path in paths:
    name = os.path.basename(path)[:-5]
    mark = "g24n" + str(time.time_ns())
    fields = {"groupName": name, "positionX": "0", "positionY": "0", "clientId": mark, "disconnectedNodeAcknowledged": "false"}
    form = "".join(f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items())
    form += f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="{name}.json"\r\nContent-Type: application/json\r\n\r\n'
    body = form.encode() + open(path, "rb").read() + f"\r\n--{mark}--\r\n".encode()
    pg = json.loads(call("POST", "/process-groups/root/process-groups/upload", body, "multipart/form-data; boundary=" + mark))["id"]

    secret = os.environ.get("NIFI_DB_PASSWORD")
    if secret and name == "normalize": # 비밀 값은 흐름 파일에 없어 올린 뒤에 넣는다
        cid = json.loads(call("GET", f"/process-groups/{pg}"))["component"]["parameterContext"]["id"]
        ctx_now = json.loads(call("GET", f"/parameter-contexts/{cid}"))
        change = {"parameter": {"name": "NIFI_DB_PASSWORD", "value": secret, "sensitive": True}}
        req = json.loads(call("POST", f"/parameter-contexts/{cid}/update-requests",
                              {"id": cid, "revision": ctx_now["revision"], "component": {"id": cid, "parameters": [change]}}))["request"]["requestId"]
        for i in range(60):
            state = json.loads(call("GET", f"/parameter-contexts/{cid}/update-requests/{req}"))["request"]
            if state.get("complete"):
                break
            time.sleep(1)
        else:
            sys.exit("DB 비밀번호 파라미터가 1분 안에 바뀌지 않았다")
        call("DELETE", f"/parameter-contexts/{cid}/update-requests/{req}")
        if state.get("failureReason"):
            sys.exit(f"DB 비밀번호 파라미터를 넣지 못했다: {state['failureReason']}")

    call("PUT", f"/flow/process-groups/{pg}/controller-services", {"id": pg, "state": "ENABLED", "disconnectedNodeAcknowledged": False})
    for i in range(60):
        found = json.loads(call("GET", f"/flow/process-groups/{pg}/controller-services"))["controllerServices"]
        if found and all(s["component"]["state"] == "ENABLED" for s in found):
            break
        time.sleep(2)
    else:
        sys.exit(f"{name}: 컨트롤러 서비스가 켜지지 않는다")
    bad = []
    for i in range(30): # 검사가 끝날 때까지 VALIDATING이다
        procs = [p["component"] for p in json.loads(call("GET", f"/process-groups/{pg}/processors"))["processors"]]
        bad = [(p["name"], p.get("validationErrors")) for p in procs if p["validationStatus"] != "VALID"]
        if not bad:
            break
        time.sleep(2)
    if bad:
        sys.exit(f"{name}: 설정이 잘못된 처리기가 있다: {bad}")
    call("PUT", f"/flow/process-groups/{pg}", {"id": pg, "state": "RUNNING", "disconnectedNodeAcknowledged": False})
    print(f"  {name}: 처리기 {len(procs)}개 시작")
PY

PORT="$("$RT" port g24n-juice 3000 | head -n 1 | sed 's/.*://')"
for i in $(seq 1 61); do
  curl -s -m 5 -o /dev/null "http://127.0.0.1:$PORT/" && break
  [ "$i" -le 60 ] || { echo "[중단] Juice Shop이 응답하지 않는다"; exit 2; }
  sleep 2
done
fluent_bit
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
fluent_bit
sleep 20
ARGS=("$HERE/../../seams/event-schema.json")
if [ "$LOAD" = 1 ]; then
  echo "== 브로커를 끄고 로그 한 줄 → Fluent Bit도 다시 띄움 → 브로커를 켬"
  "$RT" stop g24n-kafka >/dev/null
  curl -s -m 10 -o /dev/null -A "${RUN}down" "http://127.0.0.1:$PORT/rest/products/search?q=x"
  sleep 5
  "$RT" rm -f g24n-fb >/dev/null
  fluent_bit
  sleep 5
  "$RT" start g24n-kafka >/dev/null
  kwait
  sleep 40 # Fluent Bit과 NiFi가 다시 붙고 적재할 때까지
  curl -sf -m 10 -o /dev/null -X POST "$ES/events-*/_refresh" || true
  curl -sf -m 20 "$ES/events-*/_search?size=1000" > "$W/es" || { echo "FAIL Elasticsearch에 이벤트 색인이 없다"; echo '{"hits":{"hits":[]}}' > "$W/es"; }
  ARGS+=("$W/es")
fi
read_topic logs.raw.juice > "$W/raw"
read_topic logs.normalized > "$W/events"
read_topic logs.dlq.pre-normalize > "$W/dlq"

echo "== 대조"
ENRICH="$ENRICH" "$PY" "$HERE/check_web_events.py" "$RUN" "$W/raw" "$W/events" "$W/dlq" "${ARGS[@]}" \
  || { echo "실패한 항목이 있다. NiFi 로그:"; "$RT" exec g24n-nifi sh -c "grep -E 'ERROR|WARN' logs/nifi-app.log | tail -15"; exit 1; }
