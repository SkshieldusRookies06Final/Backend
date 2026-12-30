"""G-01 인수조건 시험 도우미(컴포즈 내부 네트워크 전용)."""
import json
import os
import time
from pathlib import Path

import psycopg2
from confluent_kafka import Consumer, TopicPartition

KAFKA_BOOTSTRAP = os.environ.get("G01_KAFKA", "kafka:9092")
CA_CERT = os.environ.get("G01_KAFKA_CA", "/certs/ca.crt")
ES_URL = os.environ.get("G01_ES_URL", "http://elasticsearch:9200")
KIBANA_URL = os.environ.get("G01_KIBANA_URL", "http://kibana:5601")
REDIS_HOST = os.environ.get("G01_REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("G01_REDIS_PORT", "6379"))
LOCALSTACK_URL = os.environ.get("G01_LOCALSTACK_URL", "http://localstack:4566")
NIFI_URL = os.environ.get("G01_NIFI_URL", "https://nifi:8443")

# event-schema.json(24필드) + ADR-174(user_agent, http_headers) = 26필드
FALLBACK_SCHEMA_KEYS = {
    "event_id", "@timestamp", "event_count", "ingested_at", "source_type", "host",
    "action", "event_name", "http_method", "url_path", "url_query", "user_agent",
    "http_headers", "rule_labels", "src_ip", "dst_ip", "dst_port", "user",
    "user_type", "cloud_account", "cloud_region", "src_country", "asset_name",
    "asset_criticality", "message", "raw",
}


def allowed_schema_keys():
    schema_path = os.environ.get("EVENT_SCHEMA_PATH", "")
    if schema_path and Path(schema_path).is_file():
        fields = set(json.loads(Path(schema_path).read_text(encoding="utf-8"))["fields"].keys())
        return fields | {"user_agent", "http_headers"}
    return set(FALLBACK_SCHEMA_KEYS)


def kafka_ssl_conf(**extra):
    return {
        "bootstrap.servers": KAFKA_BOOTSTRAP,
        "security.protocol": "SSL",
        "ssl.ca.location": CA_CERT,
        **extra,
    }


def open_tail_consumer(topic: str, group_id: str) -> Consumer:
    c = Consumer(
        kafka_ssl_conf(
            **{
                "group.id": group_id,
                "enable.auto.commit": False,
                "auto.offset.reset": "latest",
            }
        )
    )
    meta = c.list_topics(topic, timeout=10)
    if topic not in meta.topics or meta.topics[topic].error is not None:
        c.close()
        raise AssertionError(f"토픽 조회 실패 또는 없음: {topic}")
    tps = []
    for p in meta.topics[topic].partitions.keys():
        _, high = c.get_watermark_offsets(TopicPartition(topic, p), timeout=10)
        tps.append(TopicPartition(topic, p, high))
    c.assign(tps)
    return c


def poll_for(consumer: Consumer, predicate, timeout_s: int = 45):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        msg = consumer.poll(1.0)
        if msg is None or msg.error():
            continue
        if predicate(msg):
            return msg
    return None


def pg_connect(user: str, password: str, autocommit: bool = False):
    conn = psycopg2.connect(
        host=os.environ.get("PGHOST", "postgres"),
        port=int(os.environ.get("PGPORT", "5432")),
        user=user,
        password=password,
        dbname=os.environ.get("POSTGRES_DB", os.environ["POSTGRES_USER"]),
        connect_timeout=5,
    )
    conn.autocommit = autocommit
    return conn


def expect_err(cur, exc_type, sql: str, params=()):
    cur.execute("SAVEPOINT g01_sp")
    try:
        cur.execute(sql, params)
    except exc_type:
        return
    else:
        raise AssertionError(f"예외({exc_type.__name__})가 발생하지 않음: {sql}")
    finally:
        cur.execute("ROLLBACK TO SAVEPOINT g01_sp")
        cur.execute("RELEASE SAVEPOINT g01_sp")


def run_check(failures: list, tag: str, fn):
    try:
        fn()
        print(f"[PASS] {tag}")
    except Exception as exc:
        print(f"[FAIL] {tag}: {exc}")
        failures.append(f"[{tag}] {exc}")
