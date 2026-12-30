"""G-01 스토리 시험: Kafka 8토픽/TLS/자동생성 끔 · 보조 서비스 · NiFi 금지항목/E2E/DLQ."""
import hashlib
import json
import os
import socket
import time
import uuid
from datetime import datetime, timedelta, timezone

import requests
import urllib3
from confluent_kafka import Producer
from confluent_kafka.admin import ConfigResource, RESOURCE_TOPIC

from .ops_support import (
    ES_URL,
    KIBANA_URL,
    LOCALSTACK_URL,
    NIFI_URL,
    REDIS_HOST,
    REDIS_PORT,
    allowed_schema_keys,
    kafka_ssl_conf,
    open_tail_consumer,
    poll_for,
    run_check,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

KST = timezone(timedelta(hours=9))
EXPECTED_TOPICS = {
    "logs.raw.trail",
    "logs.raw.waf",
    "logs.raw.juice",
    "logs.normalized",
    "alerts.new",
    "logs.dlq.pre-normalize",
    "logs.dlq.post-normalize",
    "rules.changed",
}
SKELETON_VISIBLE_SECONDS = 60  # G-01_Skeleton.md 정해진 값
REQUIRED_8 = {"event_id", "@timestamp", "event_count", "ingested_at", "source_type", "host", "message", "raw"}
FORBIDDEN_LEGACY = {"severity", "cef_raw", "tenant_id"}


def _make_cloudtrail(run_id: str, src_ip: str = "198.51.100.10"):
    return {
        "eventID": run_id,
        "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventName": "ListRoles",
        "eventSource": "iam.amazonaws.com",
        "sourceIPAddress": src_ip,
    }


def _nifi_session():
    user = os.environ.get("NIFI_SINGLE_USER_USERNAME", "admin")
    pw = os.environ.get("NIFI_SINGLE_USER_PASSWORD", "ZeroLogLocal123!")
    r = requests.post(
        f"{NIFI_URL}/nifi-api/access/token",
        data={"username": user, "password": pw},
        verify=False,
        timeout=10,
    )
    assert r.status_code in (200, 201), f"NiFi 토큰 발급 실패: {r.status_code} {r.text}"
    s = requests.Session()
    s.verify = False
    s.headers.update({"Authorization": f"Bearer {r.text.strip()}"})
    return s


def _walk_nifi(session, pg_id="root"):
    flow = session.get(f"{NIFI_URL}/nifi-api/flow/process-groups/{pg_id}", timeout=10).json()["processGroupFlow"]["flow"]
    procs = list(flow.get("processors", []))
    svcs = list(session.get(f"{NIFI_URL}/nifi-api/flow/process-groups/{pg_id}/controller-services", timeout=10).json().get("controllerServices", []))
    for pg in flow.get("processGroups", []):
        sp, ss = _walk_nifi(session, pg["id"])
        procs.extend(sp)
        svcs.extend(ss)
    return procs, svcs


def test_ops_compose_skeleton_end_to_end(ops_kafka_admin, ops_kafka_producer):
    failures = []
    schema_keys = allowed_schema_keys()

    def check_supporting_services():
        with socket.create_connection((REDIS_HOST, REDIS_PORT), timeout=5) as s:
            s.sendall(b"*1\r\n$4\r\nPING\r\n")
            assert b"PONG" in s.recv(64), "Redis PING 응답 실패"

        es_info = requests.get(ES_URL, timeout=5).json()
        assert es_info["version"]["number"] == "7.10.0", f"ES 버전 불일치: {es_info['version']}"

        kb = requests.get(f"{KIBANA_URL}/api/status", timeout=10)
        assert kb.status_code == 200 and kb.json()["version"]["number"] == "7.10.1", f"Kibana 상태: {kb.status_code}"

        ls = requests.get(f"{LOCALSTACK_URL}/_localstack/health", timeout=5).json().get("services", {})
        assert ls.get("logs") in {"available", "running"}, f"LocalStack logs 상태: {ls}"
        assert ls.get("s3") in {"available", "running"}, f"LocalStack s3 상태: {ls}"

    def check_kafka_8_topics_and_config():
        meta = ops_kafka_admin.list_topics(timeout=10)
        actual = {t for t in meta.topics if not t.startswith("__")}
        assert actual == EXPECTED_TOPICS, f"누락={EXPECTED_TOPICS - actual} 초과={actual - EXPECTED_TOPICS}"
        for topic in sorted(EXPECTED_TOPICS):
            parts = meta.topics[topic].partitions
            assert len(parts) == 3, f"{topic} 파티션 수 != 3: {len(parts)}"
            for pid, pmeta in parts.items():
                assert len(pmeta.replicas) == 1, f"{topic}[{pid}] 복제 수 != 1"
        resources = [ConfigResource(RESOURCE_TOPIC, t) for t in sorted(EXPECTED_TOPICS)]
        for res, fut in ops_kafka_admin.describe_configs(resources, request_timeout=10).items():
            val = fut.result()["retention.ms"].value
            assert val == "86400000", f"{res.name} retention.ms != 86400000: {val}"

    def check_kafka_auto_create_disabled():
        fake = f"g01.nonexistent.{uuid.uuid4().hex[:8]}"
        errs = []
        p = Producer(kafka_ssl_conf(**{"acks": "all", "message.timeout.ms": 4000}))
        p.produce(fake, b"should-fail", callback=lambda err, _msg: errs.append(err))
        p.flush(6)
        assert errs and errs[0] is not None, "없는 토픽 전송에 오류 미발생"
        assert fake not in ops_kafka_admin.list_topics(timeout=5).topics, "토픽 자동 생성됨"

    def check_kafka_tls_acks_all():
        marker = f"g01-t001-{uuid.uuid4().hex}"
        c = open_tail_consumer("alerts.new", f"g01-t001-{uuid.uuid4().hex[:8]}")
        delivered = []
        try:
            ops_kafka_producer.produce(
                "alerts.new",
                key=marker.encode(),
                value=marker.encode(),
                callback=lambda err, msg: delivered.append((err, msg.topic(), msg.offset())),
            )
            assert ops_kafka_producer.flush(10) == 0
            assert delivered and delivered[0][0] is None, f"acks=all 실패: {delivered}"
            assert poll_for(c, lambda m: m.value() == marker.encode(), timeout_s=15) is not None, "TLS 메시지 미수신"
        finally:
            c.close()

    def check_nifi_static_rules():
        s = _nifi_session()
        procs, svcs = _walk_nifi(s)
        assert procs, "NiFi 프로세서 비어 있음(G-01 흐름 미배포)"
        listen = [p["component"]["name"] for p in procs if p["component"]["type"].endswith("ListenHTTP")]
        assert not listen, f"ListenHTTP 잔존: {listen}"

        consumers = [p["component"] for p in procs if p["component"]["type"].endswith("ConsumeKafka")]
        assert consumers, "ConsumeKafka 프로세서 없음"
        topics = set()
        for comp in consumers:
            props = comp["config"]["properties"]
            raw = props.get("Topics") or props.get("Topic Name(s)") or props.get("topic") or ""
            topics.update(t.strip() for t in raw.split(",") if t.strip())
        assert {"logs.raw.trail"}.issubset(topics), f"입력 토픽 불일치: {topics}"

        kafka_svcs = [cs["component"] for cs in svcs if "Kafka" in cs["component"]["type"]]
        assert kafka_svcs, "Kafka ConnectionService 없음"
        for ks in kafka_svcs:
            proto = ks["properties"].get("security.protocol", "")
            assert proto == "SSL", f"Kafka security.protocol != SSL: {proto!r} (keys={list(ks['properties'])})"

    def check_e2e_trail_to_es():
        run_id = f"g01-e2e-{uuid.uuid4().hex[:12]}"
        norm_c = open_tail_consumer("logs.normalized", f"g01-norm-{uuid.uuid4().hex[:8]}")
        try:
            sent_at = time.time()
            ops_kafka_producer.produce("logs.raw.trail", value=json.dumps(_make_cloudtrail(run_id)).encode())
            assert ops_kafka_producer.flush(10) == 0
            msg = poll_for(norm_c, lambda m: run_id.encode() in (m.value() or b""), timeout_s=45)
            assert msg is not None, f"logs.normalized에서 {run_id} 미수신"

            evt = json.loads(msg.value().decode("utf-8"))
            assert REQUIRED_8.issubset(evt.keys()), f"필수 8필드 누락: {REQUIRED_8 - evt.keys()}"
            assert not (FORBIDDEN_LEGACY & evt.keys()), f"폐기 필드 잔존: {FORBIDDEN_LEGACY & evt.keys()}"
            assert set(evt.keys()).issubset(schema_keys), f"스키마 외 필드: {set(evt.keys()) - schema_keys}"
            assert evt["source_type"] == "cloudtrail" and evt["event_count"] == 1
            want_id = hashlib.sha256(b"cloudtrail\n" + evt["raw"].encode("utf-8")).hexdigest()
            assert evt["event_id"] == want_id, f"event_id 계산 불일치: {evt['event_id']} != {want_id}"
            assert (msg.key() or b"").decode("utf-8") in {evt.get("src_ip"), evt["host"]}

            kst_date = datetime.fromisoformat(evt["@timestamp"].replace("Z", "+00:00")).astimezone(KST).strftime("%Y.%m.%d")
            expected_index = f"events-{kst_date}"
            deadline = sent_at + SKELETON_VISIBLE_SECONDS
            hits = []
            while time.time() < deadline:
                requests.post(f"{ES_URL}/events-*/_refresh", timeout=5)
                r = requests.get(f"{ES_URL}/events-*/_search", json={"query": {"term": {"event_id": evt["event_id"]}}}, timeout=5)
                if r.status_code == 200:
                    hits = r.json().get("hits", {}).get("hits", [])
                    if hits:
                        break
                time.sleep(2)
            assert len(hits) == 1, f"{SKELETON_VISIBLE_SECONDS}초 안에 한 건이 보이지 않음: {hits}"
            assert hits[0]["_index"] == expected_index, f"KST 색인 불일치: {hits[0]['_index']} != {expected_index}"
            assert hits[0]["_id"] == evt["event_id"], f"_id != event_id: {hits[0]['_id']}"
        finally:
            norm_c.close()

    def check_es_overwrite_idempotent():
        eid = uuid.uuid4().hex
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        raw = json.dumps({
            "event_id": eid,
            "@timestamp": now_iso,
            "event_count": 1,
            "ingested_at": now_iso,
            "source_type": "cloudtrail",
            "host": "iam.amazonaws.com",
            "message": "g01 idempotency check",
            "raw": json.dumps({"eventID": eid}),
        }).encode("utf-8")
        ops_kafka_producer.produce("logs.normalized", key=b"iam.amazonaws.com", value=raw)
        ops_kafka_producer.produce("logs.normalized", key=b"iam.amazonaws.com", value=raw)
        assert ops_kafka_producer.flush(10) == 0

        deadline = time.time() + 30
        hits = []
        while time.time() < deadline:
            requests.post(f"{ES_URL}/events-*/_refresh", timeout=5)
            r = requests.get(f"{ES_URL}/events-*/_search", json={"query": {"term": {"event_id": eid}}}, timeout=5)
            if r.status_code == 200 and r.json().get("hits", {}).get("hits"):
                time.sleep(2)
                requests.post(f"{ES_URL}/events-*/_refresh", timeout=5)
                hits = requests.get(
                    f"{ES_URL}/events-*/_search", json={"query": {"term": {"event_id": eid}}}, timeout=5
                ).json()["hits"]["hits"]
                break
            time.sleep(1.5)
        assert len(hits) == 1 and hits[0]["_id"] == eid, f"중복 저장 또는 _id 불일치: {hits}"

    def check_pre_normalize_dlq():
        bad = f"bad-json-{uuid.uuid4().hex[:10]}"
        wrong = f"wrong-src-{uuid.uuid4().hex[:10]}"
        good = f"after-dlq-{uuid.uuid4().hex[:10]}"
        dlq_c = open_tail_consumer("logs.dlq.pre-normalize", f"g01-predlq-{uuid.uuid4().hex[:8]}")
        norm_c = open_tail_consumer("logs.normalized", f"g01-after-{uuid.uuid4().hex[:8]}")
        try:
            ops_kafka_producer.produce("logs.raw.trail", value=f"{{not-json-{bad}".encode())
            ops_kafka_producer.produce(
                "logs.raw.trail",
                value=json.dumps({"httpRequest": {"clientIp": "1.2.3.4", "uri": f"/{wrong}"}}).encode(),
            )
            ops_kafka_producer.produce("logs.raw.trail", value=json.dumps(_make_cloudtrail(good)).encode())
            assert ops_kafka_producer.flush(10) == 0

            m_parse = None
            m_miss = None
            deadline = time.time() + 30
            while time.time() < deadline and (m_parse is None or m_miss is None):
                m = dlq_c.poll(1.0)
                if m is None or m.error():
                    continue
                val = m.value() or b""
                if m_parse is None and bad.encode() in val:
                    m_parse = m
                elif m_miss is None and wrong.encode() in val:
                    m_miss = m
            assert m_parse is not None, "비정상 JSON이 정규화 전 DLQ로 가지 않음"
            assert (m_parse.key() or b"").decode("utf-8", "replace") == "cloudtrail"
            assert json.loads(m_parse.value()) == {
                "stage": "normalize", "reason": "PARSE_ERROR", "original": f"{{not-json-{bad}",
            }
            assert m_miss is not None, "타 소스 본문이 정규화 전 DLQ로 가지 않음"
            assert (m_miss.key() or b"").decode("utf-8", "replace") == "cloudtrail"
            miss = json.loads(m_miss.value())
            assert set(miss) == {"stage", "reason", "original"}, f"DLQ 필드 불일치: {set(miss)}"
            assert (miss["stage"], miss["reason"]) == ("normalize", "MISSING_REQUIRED")
            assert wrong in miss["original"]

            assert poll_for(norm_c, lambda m: good.encode() in (m.value() or b""), timeout_s=30) is not None, \
                "DLQ 처리 뒤 정상 로그 미통과"
        finally:
            dlq_c.close()
            norm_c.close()

    def check_post_normalize_dlq():
        marker = f"es-reject-{uuid.uuid4().hex[:10]}"
        c = open_tail_consumer("logs.dlq.post-normalize", f"g01-postdlq-{uuid.uuid4().hex[:8]}")
        try:
            ops_kafka_producer.produce("logs.normalized", key=b"cloudtrail", value=f"{{broken-es-{marker}".encode())
            assert ops_kafka_producer.flush(10) == 0
            msg = poll_for(c, lambda m: marker.encode() in (m.value() or b""), timeout_s=30)
            assert msg is not None, "적재 실패 메시지가 정규화 후 DLQ로 가지 않음"
            assert "INDEX_REJECTED" in msg.value().decode("utf-8", "replace")
        finally:
            c.close()

    run_check(failures, "G01-T-001/supporting-services", check_supporting_services)
    run_check(failures, "G01-T-001/kafka-8-topics-config", check_kafka_8_topics_and_config)
    run_check(failures, "G01-T-001/kafka-auto-create-disabled", check_kafka_auto_create_disabled)
    run_check(failures, "G01-T-001/kafka-tls-acks-all", check_kafka_tls_acks_all)
    run_check(failures, "G01-T-002/nifi-static-rules", check_nifi_static_rules)
    run_check(failures, "G01-T-002/e2e-trail-to-es", check_e2e_trail_to_es)
    run_check(failures, "G01-T-002/es-overwrite-idempotent", check_es_overwrite_idempotent)
    run_check(failures, "G01-T-002/pre-normalize-dlq", check_pre_normalize_dlq)
    run_check(failures, "G01-T-002/post-normalize-dlq", check_post_normalize_dlq)

    assert not failures, "실패 항목:\n" + "\n".join(failures)
