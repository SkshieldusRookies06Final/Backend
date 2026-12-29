#!/usr/bin/env python3
"""G-01 NiFi 2.13.0 최소 뼈대 흐름 배포 스크립트."""
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("NIFI_API", "https://127.0.0.1:8090/nifi-api")
CTX = ssl._create_unverified_context()

env = {}
env_path = ROOT / ".env"
if env_path.exists():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()

USERNAME = os.environ.get("NIFI_SINGLE_USER_USERNAME") or env.get("NIFI_SINGLE_USER_USERNAME", "admin")
PASSWORD = os.environ.get("NIFI_SINGLE_USER_PASSWORD") or env.get("NIFI_SINGLE_USER_PASSWORD", "ZeroLogLocal123!")

NORMALIZE_GROOVY = r'''
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.OffsetDateTime
import org.apache.commons.io.IOUtils
import org.apache.nifi.processor.io.StreamCallback

def ff = session.get()
if (ff == null) return

def src = 'cloudtrail'
def ok = false
def kkey = src

ff = session.write(ff, { inp, out ->
    byte[] bytes = IOUtils.toByteArray(inp)
    def rawText = new String(bytes, StandardCharsets.UTF_8)
    def emit = { Map m -> out.write(JsonOutput.toJson(m).getBytes(StandardCharsets.UTF_8)) }
    def fail = { String reason -> emit([stage: 'normalize', reason: reason, original: rawText]) }

    def data
    try {
        data = new JsonSlurper().parseText(rawText)
    } catch (Exception e) {
        fail('PARSE_ERROR'); return
    }
    if (!(data instanceof Map)) { fail('PARSE_ERROR'); return }
    if (['eventID', 'eventTime', 'eventSource'].any { data[it] == null }) { fail('MISSING_REQUIRED'); return }

    def ts = data.eventTime.toString()
    try {
        OffsetDateTime.parse(ts)
    } catch (Exception e) {
        fail('INVALID_VALUE'); return
    }

    def md = MessageDigest.getInstance('SHA-256')
    md.update((src + '\n').getBytes(StandardCharsets.UTF_8))
    md.update(bytes)
    def srcIp = (data.sourceIPAddress ?: '').toString()
    def host = data.eventSource.toString()
    def name = (data.eventName ?: '').toString()
    kkey = srcIp ?: host
    emit([event_id: md.digest().encodeHex().toString(), '@timestamp': ts, event_count: 1,
          ingested_at: Instant.now().toString(), source_type: src, host: host,
          event_name: name, src_ip: srcIp, message: 'cloudtrail ' + name, raw: rawText])
    ok = true
} as StreamCallback)

ff = session.putAttribute(ff, 'source_type', src)
ff = session.putAttribute(ff, 'kafka.key', ok ? kkey : src)
session.transfer(ff, ok ? REL_SUCCESS : REL_FAILURE)
'''

ES_PUT_GROOVY = r'''
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import org.apache.commons.io.IOUtils
import org.apache.nifi.processor.io.StreamCallback

def ff = session.get()
if (ff == null) return

def src = ff.getAttribute('kafka.key') ?: 'cloudtrail'
def ok = false
def kst = ZoneId.of('Asia/Seoul')
def fmt = DateTimeFormatter.ofPattern('yyyy.MM.dd')

ff = session.write(ff, { inp, out ->
    def rawText = IOUtils.toString(inp, StandardCharsets.UTF_8)
    try {
        def evt = new JsonSlurper().parseText(rawText)
        if (!(evt instanceof Map) || !evt.containsKey('event_id') || !evt.containsKey('@timestamp')) {
            throw new IllegalArgumentException('missing event_id or @timestamp')
        }
        src = (evt.source_type ?: src).toString()
        def dt = OffsetDateTime.parse(evt['@timestamp'].toString()).atZoneSameInstant(kst)
        def idx = 'events-' + dt.format(fmt)
        def eid = evt.event_id.toString()
        HttpURLConnection conn = (HttpURLConnection) new URL("http://elasticsearch:9200/${idx}/_doc/${eid}").openConnection()
        conn.setRequestMethod('PUT')
        conn.setConnectTimeout(5000)
        conn.setReadTimeout(10000)
        conn.setDoOutput(true)
        conn.setRequestProperty('Content-Type', 'application/json')
        conn.getOutputStream().withCloseable { it.write(rawText.getBytes(StandardCharsets.UTF_8)) }
        int code = conn.getResponseCode()
        if (code < 200 || code >= 300) throw new RuntimeException("HTTP ${code}")
        out.write(rawText.getBytes(StandardCharsets.UTF_8))
        ok = true
    } catch (Exception e) {
        out.write(JsonOutput.toJson([stage: 'index', reason: 'INDEX_REJECTED', original: rawText]).getBytes(StandardCharsets.UTF_8))
    }
} as StreamCallback)

ff = session.putAttribute(ff, 'kafka.key', src)
session.transfer(ff, ok ? REL_SUCCESS : REL_FAILURE)
'''

def get_token():
    data = urllib.parse.urlencode({"username": USERNAME, "password": PASSWORD}).encode()
    req = urllib.request.Request(
        f"{BASE}/access/token",
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, context=CTX) as r:
        return r.read().decode().strip()

def wait_token():
    """NiFi가 뜰 때까지 최대 5분 기다린다."""
    for i in range(60):
        try:
            return get_token()
        except OSError:
            if i == 59:
                raise
            time.sleep(5)

def main():
    token = wait_token()

    def api(method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{BASE}{path}",
            data=data,
            method=method,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, context=CTX) as r:
                txt = r.read().decode("utf-8")
                return json.loads(txt) if txt else {}
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode('utf-8', 'replace')}")

    def create_cs(name, ctype, props):
        return api("POST", "/process-groups/root/controller-services", {
            "revision": {"version": 0},
            "component": {"name": name, "type": ctype, "properties": props},
        })

    def enable_cs(cs_id):
        cur = api("GET", f"/controller-services/{cs_id}")
        api("PUT", f"/controller-services/{cs_id}/run-status", {
            "revision": cur["revision"],
            "state": "ENABLED",
            "disconnectedNodeAcknowledged": False,
        })
        for _ in range(30):
            st = api("GET", f"/controller-services/{cs_id}")["component"]["state"]
            if st == "ENABLED":
                return
            time.sleep(0.5)
        raise RuntimeError(f"ControllerService {cs_id} 활성화 타임아웃")

    def create_proc(name, ptype, x, y, props, auto_term=None):
        return api("POST", "/process-groups/root/processors", {
            "revision": {"version": 0},
            "component": {
                "name": name,
                "type": ptype,
                "position": {"x": x, "y": y},
                "config": {"properties": props, "autoTerminatedRelationships": auto_term or []},
            },
        })

    def connect(src_id, dst_id, rels):
        return api("POST", "/process-groups/root/connections", {
            "revision": {"version": 0},
            "component": {
                "source": {"id": src_id, "groupId": "root", "type": "PROCESSOR"},
                "destination": {"id": dst_id, "groupId": "root", "type": "PROCESSOR"},
                "selectedRelationships": rels,
            },
        })

    existing = api("GET", "/flow/process-groups/root")["processGroupFlow"]["flow"]
    # G-04 · G-05 흐름은 프로세스 그룹으로 올라온다. 그룹만 있어도 임시 흐름을 만들지 않는다.
    if existing.get("processors") or existing.get("processGroups"):
        print("[SKIP] root에 이미 흐름(프로세서 또는 프로세스 그룹)이 있습니다.")
        return

    ca_pem = (ROOT / "infra" / "certs" / "ca.crt").read_text(encoding="utf-8")
    client_key_pem = (ROOT / "infra" / "certs" / "kafka.key").read_text(encoding="utf-8")
    client_crt_pem = (ROOT / "infra" / "certs" / "kafka.crt").read_text(encoding="utf-8")

    ssl_cs = create_cs(
        "G01-Kafka-SSLContext",
        "org.apache.nifi.ssl.PEMEncodedSSLContextProvider",
        {
            "Certificate Authorities Source": "PROPERTIES",
            "Certificate Authorities": ca_pem,
            "Private Key Source": "PROPERTIES",
            "Private Key": client_key_pem,
            "Certificate Chain": client_crt_pem,
        },
    )
    enable_cs(ssl_cs["id"])
    print("[OK] SSLContext 활성화:", ssl_cs["id"])

    kafka_cs = create_cs(
        "G01-Kafka3-SSL",
        "org.apache.nifi.kafka.service.Kafka3ConnectionService",
        {
            "bootstrap.servers": "kafka:9092",
            "security.protocol": "SSL",
            "SSL Context Service": ssl_cs["id"],
        },
    )
    enable_cs(kafka_cs["id"])
    print("[OK] Kafka3ConnectionService 활성화:", kafka_cs["id"])

    p_consume_raw = create_proc(
        "ConsumeRaw3",
        "org.apache.nifi.kafka.processors.ConsumeKafka",
        0, 0,
        {
            "Kafka Connection Service": kafka_cs["id"],
            "Group ID": "nifi-g01-raw",
            "Topic Format": "names",
            "Topics": "logs.raw.trail",
            "auto.offset.reset": "earliest",
            "Processing Strategy": "FLOW_FILE",
        },
    )
    p_norm = create_proc(
        "NormalizeG01",
        "org.apache.nifi.processors.script.ExecuteScript",
        420, 0,
        {"Script Engine": "Groovy", "Script Body": NORMALIZE_GROOVY},
    )
    p_pub_norm = create_proc(
        "PublishNormalized",
        "org.apache.nifi.kafka.processors.PublishKafka",
        840, -100,
        {"Kafka Connection Service": kafka_cs["id"], "Topic Name": "logs.normalized", "Kafka Key": "${kafka.key}", "Transactions Enabled": "false"},
        auto_term=["success"],
    )
    p_pub_predlq = create_proc(
        "PublishPreDLQ",
        "org.apache.nifi.kafka.processors.PublishKafka",
        840, 140,
        {"Kafka Connection Service": kafka_cs["id"], "Topic Name": "logs.dlq.pre-normalize", "Kafka Key": "${source_type}", "Transactions Enabled": "false"},
        auto_term=["success"],
    )
    p_consume_norm = create_proc(
        "ConsumeNormalized",
        "org.apache.nifi.kafka.processors.ConsumeKafka",
        0, 380,
        {
            "Kafka Connection Service": kafka_cs["id"],
            "Group ID": "nifi-g01-es",
            "Topic Format": "names",
            "Topics": "logs.normalized",
            "auto.offset.reset": "earliest",
            "Processing Strategy": "FLOW_FILE",
        },
    )
    p_es_put = create_proc(
        "PutElasticsearchKST",
        "org.apache.nifi.processors.script.ExecuteScript",
        420, 380,
        {"Script Engine": "Groovy", "Script Body": ES_PUT_GROOVY},
        auto_term=["success"],
    )
    p_pub_postdlq = create_proc(
        "PublishPostDLQ",
        "org.apache.nifi.kafka.processors.PublishKafka",
        840, 380,
        {"Kafka Connection Service": kafka_cs["id"], "Topic Name": "logs.dlq.post-normalize", "Kafka Key": "${kafka.key}", "Transactions Enabled": "false"},
        auto_term=["success"],
    )

    connect(p_consume_raw["id"], p_norm["id"], ["success"])
    connect(p_norm["id"], p_pub_norm["id"], ["success"])
    connect(p_norm["id"], p_pub_predlq["id"], ["failure"])
    connect(p_consume_norm["id"], p_es_put["id"], ["success"])
    connect(p_es_put["id"], p_pub_postdlq["id"], ["failure"])
    # Kafka에 쓰지 못한 건은 버리지 않고 성공할 때까지 같은 프로세서가 다시 쓴다(G-04 명세).
    for pub in (p_pub_norm, p_pub_predlq, p_pub_postdlq):
        connect(pub["id"], pub["id"], ["failure"])

    api("PUT", "/flow/process-groups/root", {"id": "root", "state": "RUNNING", "disconnectedNodeAcknowledged": False})
    print("[OK] G-01 최소 뼈대 프로세서 7개 시작 완료")

if __name__ == "__main__":
    main()
