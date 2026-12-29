"""검색 시험이 쓰는 도우미. 정규화 이벤트를 만들어 Elasticsearch에 바로 넣는다(적재를 거치지 않는다).

- 필드는 이벤트 스키마(Document `seams/event-schema.json`)의 26개만 쓴다. 색인 틀이 `dynamic: strict`라 그 밖의 필드는 거부된다(G-05).
- 색인은 `@timestamp`의 한국 날짜로 고른다(`events-yyyy.MM.dd` — G-05 `load_index_pattern`).
- 문서 ID는 `event_id`다. 같은 값을 다시 넣으면 덮어써 문서는 하나다.
- 기본 `event_id`는 시험용 고유 값이다. 정규화의 식별자 계산(02-1 이벤트 스키마 "만드는 법")을 흉내 내지 않는다.
  같은 식별자가 필요한 시험은 값을 직접 넘긴다.
- 모든 요청은 로컬 컴포즈의 시험용 Elasticsearch에만 보낸다. 아래를 차례로 보고, 하나라도 확인하지 못하면 멈춘다.
  1. 쿠버네티스 파드 안이 아니고 주소가 `http://elasticsearch:9200` 그대로다. localhost는 막는다(kubectl port-forward).
  2. 환경 변수 `TEST_ELASTICSEARCH_CLUSTER`에 시험용 클러스터의 이름이 있다. 값은 컴포즈를 맡은 쪽이 정한다.
  3. 이름이 사설 IPv4 하나로 풀리고, 그 주소가 이 컨테이너에 바로 붙은 네트워크에 있으며 게이트웨이가 아니다.
  4. 그 주소의 Elasticsearch가 밝히는 클러스터 이름과 자기 주소(publish_address)가 2 · 3과 같다.
  1 ~ 3은 요청 없이 본다. 4는 읽기 요청 하나이고, 지우기 · 넣기는 그 뒤에만 나간다.
- 확인한 IP로만 연결한다. 이름을 다시 풀지 않으므로 확인한 곳과 연결하는 곳이 같다.
- 리다이렉션을 따르지 않고 3xx 응답은 거부한다. 환경 변수의 프록시(HTTP_PROXY 등)를 쓰지 않는다.
- 오류 메시지에 설정된 주소를 적지 않는다(사용자 정보가 들어 있을 수 있다).
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import uuid
from datetime import datetime, timedelta, timezone

import requests

# 이벤트 스키마의 필드 26개(순서도 스키마와 같다). 시험 컨테이너에는 seams가 붙지 않아 여기 옮겨 둔다.
FIELDS = (
    "event_id", "@timestamp", "event_count", "ingested_at", "source_type", "host",
    "action", "event_name", "http_method", "url_path", "url_query", "user_agent", "http_headers",
    "rule_labels", "src_ip", "dst_ip", "dst_port", "user", "user_type", "cloud_account", "cloud_region",
    "src_country", "asset_name", "asset_criticality", "message", "raw",
)
REQUIRED = ("event_id", "@timestamp", "event_count", "ingested_at", "source_type", "host", "message", "raw")
STRING_FIELDS = ("event_id", "@timestamp", "ingested_at", "source_type", "host", "action", "event_name",
                 "http_method", "url_path", "url_query", "user_agent", "http_headers", "src_ip", "dst_ip", "user",
                 "user_type", "cloud_account", "cloud_region", "src_country", "asset_name", "asset_criticality",
                 "message", "raw")
PORT_MAX = 65535
ENUMS = {
    "source_type": ("cloudtrail", "aws_waf", "web"),
    "action": ("allow", "deny", "success", "failure"),
    "asset_criticality": ("high", "medium", "low"),
}

INDEX_PREFIX = "events-"
INDEX_PATTERN = INDEX_PREFIX + "*"
KST = timezone(timedelta(hours=9))
EVENT_ID_RE = re.compile(r"[0-9a-f]{64}")  # fullmatch로 쓴다(끝 줄바꿈도 막는다)
DEFAULT_URL = "http://elasticsearch:9200"
TEST_HOST, TEST_PORT = "elasticsearch", 9200
CLUSTER_ENV = "TEST_ELASTICSEARCH_CLUSTER"
DEFAULT_CLUSTERS = ("elasticsearch", "docker-cluster")  # 배포판 · 도커 이미지의 기본 이름. 아무것도 가려내지 못한다
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
BULK_CHUNK = 500


class UnsafeElasticsearch(RuntimeError):
    """시험용 Elasticsearch인지 확인하지 못했거나, 다른 곳으로 보내려 했다(리다이렉션)."""


def iso(value):
    """datetime이나 문자열을 UTC ISO 8601(밀리초 · Z)로 바꾼다. 시간대가 없는 datetime은 받지 않는다."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("시각에 시간대 정보(UTC 또는 UTC 오프셋)가 없습니다: %r" % value)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def random_event_id():
    """검색 시험용 이벤트 식별자: 부를 때마다 새 소문자 16진수 64자.

    정규화가 만드는 식별자가 아니다. 정규화의 계산(로그 소스마다 입력이 다르다 — 02-1 이벤트 스키마
    "만드는 법")은 정규화 담당이 구현하고 검증한다. 이 값은 시험 문서를 서로 가르는 데만 쓴다.
    """
    return hashlib.sha256(uuid.uuid4().bytes).hexdigest()


def index_for(timestamp):
    """`@timestamp`의 한국 날짜 색인 이름. 예: 2026-12-14T15:00:00Z → events-2026.12.15."""
    moment = datetime.fromisoformat(iso(timestamp).replace("Z", "+00:00"))
    return INDEX_PREFIX + moment.astimezone(KST).strftime("%Y.%m.%d")


def make_event(timestamp=None, ingested_at=None, event_id=None, **fields):
    """정규화 이벤트 하나. 필수 8개는 주지 않으면 채운다.

    - `timestamp`는 `@timestamp`다(파이썬 인자 이름에 @를 쓸 수 없다). 없으면 지금.
    - `ingested_at`이 없으면 `@timestamp`와 같다.
    - `event_id`가 없으면 시험용 고유 값(`random_event_id`)이다. `raw`와 상관없고 정규화의 계산과도 다르다.
    - 주지 않은 선택 필드는 null이다. 스키마에 없는 필드를 주면 ValueError.
    """
    unknown = set(fields) - set(FIELDS)
    if "@timestamp" in fields or unknown:
        raise ValueError("스키마에 없거나 timestamp로 넘길 필드: %s" % sorted(unknown | ({"@timestamp"} & set(fields))))
    now = datetime.now(timezone.utc)
    event = dict.fromkeys(FIELDS)
    event.update(event_count=1, source_type="cloudtrail", host="search-test", message="search test event")
    event.update(fields)
    event["@timestamp"] = iso(timestamp if timestamp is not None else now)
    event["ingested_at"] = iso(ingested_at) if ingested_at is not None else event["@timestamp"]
    if event["raw"] is None:
        event["raw"] = json.dumps({"test_event": uuid.uuid4().hex}, separators=(",", ":"))
    event["event_id"] = event_id if event_id is not None else random_event_id()
    check(event)
    return event


def is_port_range(value):
    """`dst_port`의 항목인가: `gte` · `lte` 두 정수만 있고 0 ≤ gte ≤ lte ≤ 65535(02-1 이벤트 스키마 · ADR-181)."""
    return (isinstance(value, dict) and set(value) == {"gte", "lte"}
            and all(type(v) is int for v in value.values())  # bool(True)도 막는다
            and 0 <= value["gte"] <= value["lte"] <= PORT_MAX)


def check(event):
    """스키마의 필드 · 타입 · 필수 8개 · 식별자 꼴 · 허용 값 · 포트 범위 · 이벤트 수(1)를 본다. 틀리면 ValueError."""
    unknown = set(event) - set(FIELDS)
    if unknown:
        raise ValueError("스키마에 없는 필드: %s" % sorted(unknown))
    missing = [f for f in REQUIRED if event.get(f) in (None, "")]
    if missing:
        raise ValueError("필수 필드가 비었다: %s" % missing)
    for field in STRING_FIELDS:
        if event.get(field) is not None and not isinstance(event[field], str):
            raise ValueError("%s는 문자열: %r" % (field, event[field]))
    labels, ports = event.get("rule_labels"), event.get("dst_port")
    if labels is not None and not (isinstance(labels, list) and all(isinstance(v, str) for v in labels)):
        raise ValueError("rule_labels는 문자열 목록: %r" % (labels,))
    if ports is not None and not (isinstance(ports, list) and all(is_port_range(v) for v in ports)):
        raise ValueError("dst_port는 포트 범위({gte, lte} · 0~%d · gte ≤ lte) 목록: %r" % (PORT_MAX, ports))
    if type(event["event_count"]) is not int or event["event_count"] != 1:  # bool(True)도 막는다
        raise ValueError("event_count는 정수 1: %r" % event["event_count"])
    if not EVENT_ID_RE.fullmatch(event["event_id"]):
        raise ValueError("event_id는 소문자 16진수 64자: %r" % event["event_id"])
    for field in ("@timestamp", "ingested_at"):
        iso(event[field])  # 읽을 수 없거나 시간대가 없으면 ValueError
    if event.get("dst_ip") is not None:
        ipaddress.ip_address(event["dst_ip"])  # 스키마 format: ip
    for field, allowed in ENUMS.items():
        if event.get(field) is not None and event[field] not in allowed:
            raise ValueError("%s 필드에 허용되지 않는 값이 입력되었습니다. 입력값: %r, 허용값: %s"
                             % (field, event[field], allowed))


def read_routes(path="/proc/net/route"):
    """이 컨테이너의 IPv4 경로 목록 [(네트워크, 게이트웨이)]. 바로 붙은 네트워크의 게이트웨이는 0.0.0.0이다."""
    def address(value):  # 커널은 리틀 엔디언 16진수로 적는다
        return ipaddress.ip_address(int(value, 16).to_bytes(4, "little"))
    routes = []
    with open(path, encoding="ascii") as f:
        for line in f.readlines()[1:]:
            column = line.split()
            if int(column[3], 16) & 1:  # RTF_UP
                routes.append((ipaddress.ip_network("%s/%s" % (address(column[1]), address(column[7]))), address(column[2])))
    return routes


def is_on_link(ip, routes):
    """라우터를 거치지 않고 바로 닿는 이웃인가. 가장 좁은 경로로 보고, 게이트웨이(도커에서는 호스트 PC)는 아니다."""
    matched = [(network.prefixlen, gateway) for network, gateway in routes if ip in network]
    narrowest = max((length for length, _ in matched), default=0)
    return (narrowest > 0 and all(gateway.is_unspecified for length, gateway in matched if length == narrowest)
            and ip not in {gateway for _, gateway in routes})


def find_test_target(url, resolve=socket.getaddrinfo, routes=read_routes):
    """요청 없이 볼 수 있는 것을 모두 보고 (연결할 IP, 기대하는 클러스터 이름)을 준다. 확인하지 못하면 UnsafeElasticsearch."""
    if os.environ.get("KUBERNETES_SERVICE_HOST"):  # 쿠버네티스가 모든 파드에 넣는 값
        raise UnsafeElasticsearch("쿠버네티스 파드 안에서는 요청하지 않는다")
    if url != DEFAULT_URL:
        raise UnsafeElasticsearch("Elasticsearch 주소가 %s가 아니라 요청하지 않는다" % DEFAULT_URL)
    cluster = os.environ.get(CLUSTER_ENV, "").strip()
    if not cluster or cluster in DEFAULT_CLUSTERS:
        raise UnsafeElasticsearch("%s에 시험용 클러스터의 이름이 없어(또는 기본 이름이라) 요청하지 않는다" % CLUSTER_ENV)
    try:
        found = {info[4][0] for info in resolve(TEST_HOST, TEST_PORT, family=socket.AF_INET, proto=socket.IPPROTO_TCP)}
    except OSError:
        found = set()
    if len(found) != 1:
        raise UnsafeElasticsearch("%s가 IPv4 주소 하나로 풀리지 않아 요청하지 않는다(%d개)" % (TEST_HOST, len(found)))
    ip = ipaddress.ip_address(found.pop())
    if not any(ip in network for network in PRIVATE_NETWORKS):
        raise UnsafeElasticsearch("%s가 사설 주소가 아니라 요청하지 않는다: %s" % (TEST_HOST, ip))
    try:
        neighbor = is_on_link(ip, routes())
    except (OSError, ValueError, IndexError):  # 리눅스 컨테이너가 아니면 확인할 수 없다
        raise UnsafeElasticsearch("네트워크 경로를 읽지 못해 요청하지 않는다(시험 컨테이너에서 돌린다)") from None
    if not neighbor:
        raise UnsafeElasticsearch("%s가 같은 네트워크의 다른 컨테이너가 아니라 요청하지 않는다: %s" % (TEST_HOST, ip))
    return str(ip), cluster


class EventStore:
    """시험용 Elasticsearch에 이벤트를 넣고 비운다."""

    def __init__(self, url=None, session=None, timeout=30, resolve=socket.getaddrinfo, routes=read_routes):
        self.url = (url or os.environ.get("ELASTICSEARCH_URL") or DEFAULT_URL).rstrip("/")
        if session is None:
            session = requests.Session()
            session.trust_env = False  # HTTP_PROXY · HTTPS_PROXY · ALL_PROXY · .netrc를 쓰지 않는다
        self.http = session
        self.timeout = timeout
        self.resolve = resolve
        self.routes = routes
        self.base = None  # 확인을 마친 Elasticsearch의 주소(IP). 그 뒤 요청은 모두 여기로만 간다

    def _call(self, method, path, **kwargs):
        """모든 요청이 지나는 곳. 시험용 Elasticsearch인지 확인한 뒤에만 보낸다."""
        if self.base is None:
            self.base = self._identify()
        return self._send(method, self.base + path, **kwargs)

    def _identify(self):
        ip, cluster = find_test_target(self.url, self.resolve, self.routes)
        address = "%s:%d" % (ip, TEST_PORT)
        info = self._send("GET", "http://%s/_nodes/_local/http" % address)
        try:
            [node] = info["nodes"].values()
            name, published = info["cluster_name"], node["http"]["publish_address"].rpartition("/")[2]  # 이름/IP:포트 꼴도 있다
        except (AttributeError, KeyError, TypeError, ValueError):
            raise UnsafeElasticsearch("Elasticsearch가 자기 정보를 밝히지 않아 멈춘다") from None
        if name != cluster:
            raise UnsafeElasticsearch("클러스터 이름이 %s와 달라 멈춘다" % CLUSTER_ENV)
        if published != address:  # 포트 포워딩 · 프록시 뒤의 Elasticsearch는 자기 주소를 밝힌다
            raise UnsafeElasticsearch("연결한 주소와 Elasticsearch가 밝힌 주소가 달라 멈춘다: %s, %s" % (address, published))
        return "http://" + address

    def _send(self, method, url, **kwargs):
        response = self.http.request(method, url, timeout=self.timeout, allow_redirects=False, **kwargs)
        if 300 <= response.status_code < 400:  # 다른 곳으로 보내려는 응답은 따르지 않는다
            raise UnsafeElasticsearch("리다이렉션을 따르지 않는다: %s 응답 %s" % (method, response.status_code))
        response.raise_for_status()
        return response.json()

    def reachable(self):
        try:
            self._call("GET", "/")
            return True
        except requests.RequestException:
            return False

    def reset(self):
        """`events-*` 색인을 지운다. 색인 틀은 남긴다(G-05가 올린 것)."""
        self._call("DELETE", "/" + INDEX_PATTERN, params={"allow_no_indices": "true", "ignore_unavailable": "true"})

    def insert(self, *events):
        """이벤트를 한국 날짜 색인에 넣고 새로 고친다. 넣은 이벤트의 색인 이름을 차례대로 돌려준다.

        한 건이라도 거부되면(예: 색인 틀에 없는 필드) 그 이유를 담아 RuntimeError.
        """
        events = [e for group in events for e in (group if isinstance(group, (list, tuple)) else [group])]
        indices = []
        for start in range(0, len(events), BULK_CHUNK):
            lines = []
            for event in events[start:start + BULK_CHUNK]:
                check(event)
                index = index_for(event["@timestamp"])
                indices.append(index)
                lines.append(json.dumps({"index": {"_index": index, "_id": event["event_id"]}}))
                lines.append(json.dumps(event, ensure_ascii=False))
            body = ("\n".join(lines) + "\n").encode("utf-8")
            result = self._call("POST", "/_bulk", params={"refresh": "true"}, data=body,
                                headers={"Content-Type": "application/x-ndjson"})
            if result.get("errors"):
                failed = [i["index"] for i in result["items"] if "error" in i["index"]]
                raise RuntimeError("넣지 못한 이벤트 %d건: %s" % (len(failed), failed[0]))
        return indices

    def count(self, index=INDEX_PATTERN, query=None):
        body = {"query": query} if query else None
        return self._call("POST", "/%s/_count" % index, json=body,
                          params={"allow_no_indices": "true", "ignore_unavailable": "true"})["count"]

    def find(self, event_id, index=INDEX_PATTERN):
        """식별자로 찾은 문서들(색인 이름 · 원문). 새로 고침 뒤라 바로 보인다."""
        hits = self._call("POST", "/%s/_search" % index, json={"query": {"ids": {"values": [event_id]}}},
                          params={"allow_no_indices": "true", "ignore_unavailable": "true"})["hits"]["hits"]
        return [(h["_index"], h["_source"]) for h in hits]
