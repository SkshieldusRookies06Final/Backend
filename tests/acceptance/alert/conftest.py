"""알림 인수 시험의 도우미(G07a-T-003) — 탐지 결과 넣기 · 알림 직접 넣기 · DLQ 읽기 · 컨테이너 내리기와 올리기.

G-07a · G-07b · G-07c · G-07d · G-07e의 시험이 같이 쓴다.
- PostgreSQL은 관리 계정 zerolog로 붙는다(G-02의 시험과 같다). 시험마다 연결을 새로 열어 PostgreSQL을 내렸다 올려도 쓸 수 있다.
- Kafka는 컴포즈 안쪽 리스너(KAFKA_BOOTSTRAP_SERVERS)로 붙는다.
- 정규화 후 DLQ의 이름은 환경 변수 ALERT_DLQ_TOPIC으로 받는다(기본 logs.dlq.post-normalize — 02-2_Topics.md).
- 컨테이너를 내리고 올리는 것은 호스트의 run_with_host.sh가 한다. 시험 컨테이너는 다른 컨테이너를 멈추지 못한다.
"""
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import psycopg2
import pytest
from confluent_kafka import Consumer, KafkaException, Producer, TopicPartition

ALERTS_TOPIC = "alerts.new"
NORMALIZED_TOPIC = "logs.normalized"
DLQ_TOPIC = os.environ.get("ALERT_DLQ_TOPIC", "logs.dlq.post-normalize")
SAVE_GROUP = "alert-save"
REQUIRED = ("detection_id", "rule_id", "engine", "source_type", "priority",
            "group", "matched_rules", "occurred_at", "detected_at")


def bootstrap():
    return os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")


def utc(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_detection_id():
    """시험마다 다른 소문자 16진수 64자."""
    return uuid.uuid4().hex + uuid.uuid4().hex


def detection(**changes):
    """탐지 결과 한 건 — 알림 메시지 필드 13개 가운데 필수 9개를 채운다(02-3_Alert.md "필드").

    바꿀 값만 넘긴다. 값을 None으로 주면 그 필드를 뺀다. 기본은 R-002(루트 계정 사용 · P1)다.
    """
    now = datetime.now(timezone.utc)
    m = {
        "detection_id": new_detection_id(),
        "rule_id": "R-002",
        "engine": "simple",
        "source_type": "cloudtrail",
        "priority": "P1",
        "group": {"cloud_account": "123456789012"},
        "matched_rules": ["R-002"],
        "occurred_at": utc(now - timedelta(seconds=2)),
        "detected_at": utc(now),
    }
    m.update(changes)
    return {k: v for k, v in m.items() if v is not None}


# ---------------------------------------------------------------- PostgreSQL

def pg_connect(timeout=60):
    """관리 계정으로 새 연결. PostgreSQL이 올라오는 중이면 닿을 때까지 기다린다."""
    until = time.monotonic() + timeout
    while True:
        try:
            conn = psycopg2.connect(user=os.environ["POSTGRES_USER"], password=os.environ["POSTGRES_PASSWORD"],
                                    dbname=os.environ.get("POSTGRES_DB", os.environ["POSTGRES_USER"]),
                                    connect_timeout=3)
            conn.autocommit = True
            return conn
        except psycopg2.OperationalError:
            if time.monotonic() > until:
                raise
            time.sleep(0.5)


class AlertDb:
    """알림 테이블을 직접 다룬다. 관리 계정이라 테이블 이름에 스키마(alert)를 붙인다(ADR-173)."""

    def sql(self, sql, *params):
        conn = pg_connect()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall() if cur.description else None
        finally:
            conn.close()

    def reset(self):
        """두 테이블과 알림을 가리키는 대응 기록(responses 등)을 비운다. 번호는 되돌리지 않는다 — 스트림(G-07e)의 커서가 번호에 기댄다."""
        self.sql("TRUNCATE alert.alert_history, alert.alerts CASCADE")

    def count(self, where="TRUE", *params):
        return self.sql(f"SELECT count(*) FROM alert.alerts WHERE {where}", *params)[0][0]

    def history_count(self, where="TRUE", *params):
        return self.sql(f"SELECT count(*) FROM alert.alert_history WHERE {where}", *params)[0][0]

    def rows(self, where="TRUE", *params):
        """알림 행을 dict로. 시각은 datetime이다."""
        conn = pg_connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT * FROM alert.alerts WHERE {where} ORDER BY id", params)
                names = [d[0] for d in cur.description]
                return [dict(zip(names, r)) for r in cur.fetchall()]
        finally:
            conn.close()

    def insert(self, status="NEW", assignee_id=None, verdict=None, ml_probability=None,
               occurred_at=None, created_at=None, **fields):
        """시험 준비로 알림 한 건을 직접 넣고 id를 돌려준다(G-07c 등의 "DB에 직접 넣은 알림").

        상태와 열의 관계(ck_alerts_status_columns)를 지킨다 — ACK는 담당 요원, CLOSED는 담당 요원과 판정이 있어야 한다.
        담당 요원과 판정을 주지 않으면 그 상태에 맞는 값을 채운다.
        """
        if status in ("ACK", "CLOSED") and assignee_id is None:
            assignee_id = "analyst-" + uuid.uuid4().hex[:8]
        if status == "CLOSED" and verdict is None:
            verdict = "TRUE_POSITIVE"
        m = detection(**fields)
        occurred = occurred_at or datetime.fromisoformat(m["occurred_at"].replace("Z", "+00:00"))
        row = self.sql("""
            INSERT INTO alert.alerts (detection_id, rule_id, engine, source_type, priority, group_key,
                                      matched_rules, occurred_at, detected_at, response, status, assignee_id,
                                      verdict, ml_probability, created_at)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, COALESCE(%s, now()))
            RETURNING id""",
                       m["detection_id"], m["rule_id"], m["engine"], m["source_type"], m["priority"],
                       json.dumps(m["group"]), json.dumps(m["matched_rules"]), occurred,
                       occurred + timedelta(seconds=2), m.get("response"), status, assignee_id, verdict,
                       ml_probability, created_at)
        return row[0][0]


# ---------------------------------------------------------------- Kafka

def produce(topic, value, key=None):
    """한 건을 넣고 브로커의 확인(acks=all)을 받는다. (파티션, 오프셋)을 돌려준다."""
    out = {}

    def done(err, msg):
        out["err"], out["msg"] = err, msg

    p = Producer({"bootstrap.servers": bootstrap(), "acks": "all"})
    p.produce(topic, value=value.encode() if isinstance(value, str) else value,
              key=key.encode() if isinstance(key, str) else key, on_delivery=done)
    p.flush(15)
    if out.get("err") is not None or "msg" not in out:
        raise KafkaException(out.get("err") or "넣지 못했다")
    return out["msg"].partition(), out["msg"].offset()


def end_offsets(topic):
    """토픽의 파티션마다 끝 오프셋."""
    c = Consumer({"bootstrap.servers": bootstrap(), "group.id": "test-" + uuid.uuid4().hex})
    try:
        md = c.list_topics(topic, timeout=10).topics[topic]
        if md.error is not None:
            raise KafkaException(md.error)
        return {p: c.get_watermark_offsets(TopicPartition(topic, p), timeout=10)[1] for p in md.partitions}
    finally:
        c.close()


class AlertTopic:
    """알림 토픽 alerts.new에 탐지 결과를 넣고, 알림 처리 작업(소비자 그룹 alert-save)이 끝냈는지 본다."""

    def __init__(self):
        self.sent = []  # (파티션, 오프셋)

    def put(self, message, key=None):
        """탐지 결과 하나(dict는 JSON으로, str은 그대로)를 넣는다. 키는 규칙 번호 + 그룹 키 값이다."""
        if isinstance(message, dict):
            key = key or "{}|{}".format(message.get("rule_id"), json.dumps(message.get("group"), sort_keys=True))
            message = json.dumps(message)
        where = produce(ALERTS_TOPIC, message, key)
        self.sent.append(where)
        return where

    def committed(self):
        """소비자 그룹 alert-save가 파티션마다 커밋한 오프셋(없으면 -1)."""
        c = Consumer({"bootstrap.servers": bootstrap(), "group.id": SAVE_GROUP, "enable.auto.commit": False})
        try:
            parts = [TopicPartition(ALERTS_TOPIC, p) for p in end_offsets(ALERTS_TOPIC)]
            return {tp.partition: tp.offset for tp in c.committed(parts, timeout=10)}
        finally:
            c.close()

    def wait_consumed(self, timeout=30):
        """넣은 메시지를 알림 처리 작업이 모두 끝내고(저장 · 중복 · DLQ) 오프셋을 커밋할 때까지 기다린다."""
        need = {}
        for part, off in self.sent:
            need[part] = max(need.get(part, -1), off + 1)
        until = time.monotonic() + timeout
        while True:
            got = self.committed()
            if all(got.get(p, -1) >= o for p, o in need.items()):
                return
            if time.monotonic() > until:
                raise AssertionError(f"{timeout}초 안에 커밋되지 않았다 — 기다린 것 {need} · 커밋 {got}")
            time.sleep(0.3)


class Dlq:
    """정규화 후 DLQ를 읽는다. 시험이 시작할 때의 끝 오프셋 뒤에 들어온 것만 본다."""

    def __init__(self):
        self.start = end_offsets(DLQ_TOPIC)

    def records(self, wait=2.0):
        """시작한 뒤 들어온 DLQ 메시지 전부를 [{"key", "stage", "reason", "original"}]로. wait초 동안 더 들어오기를 기다린다."""
        c = Consumer({"bootstrap.servers": bootstrap(), "group.id": "test-" + uuid.uuid4().hex,
                      "enable.auto.commit": False})
        try:
            c.assign([TopicPartition(DLQ_TOPIC, p, o) for p, o in self.start.items()])
            out, until = [], time.monotonic() + wait
            while time.monotonic() < until:
                msg = c.poll(0.3)
                if msg is None or msg.error():
                    continue
                v = json.loads(msg.value())
                v["key"] = msg.key().decode() if msg.key() else None
                v["timestamp_ms"] = msg.timestamp()[1]
                out.append(v)
            return out
        finally:
            c.close()

    def of(self, original, wait=2.0):
        """그 원본(받은 메시지 값 그대로)의 DLQ 메시지들."""
        return [r for r in self.records(wait) if r["original"] == original]

    def count_by_reason(self, wait=2.0):
        out = {}
        for r in self.records(wait):
            out[r["reason"]] = out.get(r["reason"], 0) + 1
        return out


# ---------------------------------------------------------------- 호스트 제어

class Host:
    """호스트의 run_with_host.sh에 컴포즈 서비스를 내리고(stop) 올리라고(start) 부탁한다.

    시험 컨테이너는 다른 컨테이너를 멈추지 못한다. 그래서 /control 폴더(호스트와 같이 붙인다)에 부탁 파일을 쓰고
    호스트 스크립트의 답 파일을 기다린다. run_with_host.sh 없이 돌리면 이 도우미를 쓰는 시험은 건너뛴다.
    """

    def __init__(self, path):
        self.path = path

    def _ask(self, verb, service, timeout=120):
        rid = uuid.uuid4().hex
        tmp = os.path.join(self.path, f".{rid}.tmp")
        with open(tmp, "w") as f:
            f.write(f"{rid} {verb} {service}\n")
        os.rename(tmp, os.path.join(self.path, f"request.{rid}"))
        answer = os.path.join(self.path, f"answer.{rid}")
        until = time.monotonic() + timeout
        while not os.path.exists(answer):
            if time.monotonic() > until:
                raise AssertionError(f"호스트가 {timeout}초 안에 답하지 않았다: {verb} {service}")
            time.sleep(0.1)
        with open(answer) as f:
            code = int(f.read().strip() or "1")
        os.remove(answer)
        return code

    def stop(self, service):
        """서비스를 내린다. 컴포즈에 없는 서비스면 시험을 건너뛴다."""
        if self._ask("stop", service) != 0:
            pytest.skip(f"컴포즈 서비스 {service}를 내리지 못했다(없는 서비스일 수 있다)")

    def start(self, service):
        """서비스를 올린다. 기다리지 않고 돌아온다 — 올라왔는지는 시험이 본다."""
        assert self._ask("start", service) == 0, f"{service}를 올리지 못했다"


# ---------------------------------------------------------------- 흉내 ML 서버 (G07a-T-004)

class MlMock:
    """흉내 ML 서버(ml_mock.py)에 응답을 정해 두고, 받은 요청을 읽는다.

    알림 처리 작업은 ml_service_url로 이 서버를 부른다(컴포즈 시험 프로필 — ML_SERVICE_URL=http://ml-mock:8000).
    """

    def __init__(self, url):
        self.url = url.rstrip("/")

    def _call(self, method, path, body=None):
        import requests  # 시험 컨테이너에 있다(requirements.txt)
        r = requests.request(method, self.url + path, json=body, timeout=5)
        r.raise_for_status()
        return r.json()

    def reset(self):
        self._call("POST", "/_mock/reset")

    def script(self, *responses):
        """차례로 돌려줄 응답. 하나는 {"status": 200, "body": {...}, "delay": 초}."""
        self._call("POST", "/_mock/script", {"responses": list(responses)})

    def requests(self):
        """받은 POST /predict 요청들. body는 받은 문자열 그대로다."""
        return self._call("GET", "/_mock/requests")

    def wait_requests(self, n, timeout=15):
        """요청이 n건 올 때까지 기다린다."""
        until = time.monotonic() + timeout
        while True:
            got = self.requests()
            if len(got) >= n:
                return got
            if time.monotonic() > until:
                raise AssertionError(f"{timeout}초 안에 흉내 ML 서버가 받은 요청이 {n}건이 되지 않았다 — {len(got)}건")
            time.sleep(0.3)


@pytest.fixture
def ml_mock():
    """흉내 ML 서버. 시험마다 기록과 정해 둔 응답을 비우고 시작한다."""
    mock = MlMock(os.environ.get("ML_MOCK_URL", "http://ml-mock:8000"))
    try:
        mock.reset()
    except Exception as e:  # 컴포즈 시험 프로필의 ml-mock이 없으면 이 시험은 돌릴 수 없다
        raise AssertionError(f"흉내 ML 서버({mock.url})에 닿지 못했다 — 컴포즈 시험 프로필의 ml-mock 확인: {e}")
    return mock


@pytest.fixture
def alert_db():
    """알림 테이블 도우미. 시험마다 두 테이블을 비우고 시작한다."""
    db = AlertDb()
    db.reset()
    return db


@pytest.fixture
def alert_topic():
    return AlertTopic()


@pytest.fixture
def dlq():
    return Dlq()


@pytest.fixture
def host():
    path = os.environ.get("HOST_CONTROL")
    if not path or not os.path.isdir(path):
        pytest.skip("컨테이너를 내리고 올리는 시험이다. 호스트에서 sh tests/acceptance/alert/run_with_host.sh -k <이름>으로 돌린다")
    h = Host(path)
    stopped = []
    real_stop = h.stop

    def stop(service):
        real_stop(service)
        stopped.append(service)

    h.stop = stop
    yield h
    for service in stopped:  # 시험이 중간에 실패해도 내린 것을 다시 올린다
        h._ask("start", service)


# ---------------------------------------------------------------- 알림 목록 · 요약 (G-07c · G-07d)
# 요원의 토큰은 시험 코드가 JWT_SECRET으로 직접 서명해 만든다(G-02의 지난 토큰 시험과 같은 방법).

T = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)


def agent_headers(agent):
    now = int(time.time())
    token = jwt.encode({"sub": agent, "iat": now, "exp": now + 3600}, os.environ["JWT_SECRET"], algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def agent_a():
    return "a" + uuid.uuid4().hex[:12]


@pytest.fixture
def agent_b():
    return "b" + uuid.uuid4().hex[:12]


@pytest.fixture
def as_agent(gateway):
    """요원 한 명의 토큰으로 게이트웨이를 부른다."""
    return lambda agent, path: gateway.get(path, headers=agent_headers(agent))


class Alerts:
    def __init__(self, query):
        self.query = query

    def reset(self):
        self.query("DELETE FROM alert.alert_history RETURNING id")  # 공용 query는 결과를 읽는다
        self.query("DELETE FROM alert.alerts RETURNING id")

    def rule(self, rule_id, name):
        """규칙 테이블의 필수 열(G-01 01_detect_rules.sql)을 채워 넣는다. 알림 서비스는 id · name만 읽는다."""
        self.query("INSERT INTO detect.detect_rules (id, name, engine, source_types, condition, priority, group_by) "
                   "VALUES (%s, %s, 'simple', ARRAY['cloudtrail'], '{}'::jsonb, 'P1', 'src_ip') "
                   "ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING id", rule_id, name)

    def add(self, priority="P1", occurred_at=T, status="NEW", assignee=None, verdict=None,
            probability=None, rule_id="R-001", created_at=None):
        """ck_alerts_status_columns를 지켜 넣는다: ACK는 담당 요원, CLOSED는 담당 요원과 판정이 있다."""
        return self.query(
            """INSERT INTO alert.alerts (detection_id, rule_id, engine, source_type, priority, group_key,
                   matched_rules, occurred_at, detected_at, status, assignee_id, verdict, ml_probability, created_at)
               VALUES (%s, %s, 'simple', 'aws_waf', %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s,
                       COALESCE(%s, now()))
               RETURNING id""",
            uuid.uuid4().hex + uuid.uuid4().hex, rule_id, priority, json.dumps({"src_ip": "203.0.113.7"}),
            json.dumps([rule_id]), occurred_at, occurred_at, status, assignee, verdict, probability,
            created_at)[0][0]

    def ack(self, priority, occurred_at, agent):
        return self.add(priority, occurred_at, status="ACK", assignee=agent)

    def closed(self, priority, occurred_at, agent, verdict="TRUE_POSITIVE"):
        return self.add(priority, occurred_at, status="CLOSED", assignee=agent, verdict=verdict)


@pytest.fixture
def alerts(query):
    a = Alerts(query)
    a.reset()
    return a


def ids(res):
    return [item["id"] for item in res.json()["items"]]
