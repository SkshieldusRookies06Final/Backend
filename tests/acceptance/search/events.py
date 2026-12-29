"""검색 시험이 쓰는 도우미. 정규화 이벤트를 만들어 Elasticsearch에 바로 넣는다(적재를 거치지 않는다).

- 필드는 이벤트 스키마(Document `seams/event-schema.json`)의 26개만 쓴다. 색인 틀이 `dynamic: strict`라 그 밖의 필드는 거부된다(G-05).
- 색인은 `@timestamp`의 한국 날짜로 고른다(`events-yyyy.MM.dd` — G-05 `load_index_pattern`).
- 문서 ID는 `event_id`다. 같은 값을 다시 넣으면 덮어써 문서는 하나다.
- 기본 `event_id`는 시험용 고유 값이다. 정규화의 식별자 계산(02-1 이벤트 스키마 "만드는 법")을 흉내 내지 않는다.
  같은 식별자가 필요한 시험은 값을 직접 넘긴다.
- 지우기(`events-*`)는 로컬 컴포즈의 시험용 Elasticsearch에서만 한다. 그 밖의 주소면 지우지 않고 멈춘다.
  - 주소는 http · 허용한 호스트 이름 · 사설이나 루프백 주소로만 풀려야 한다.
  - 리다이렉션을 따르지 않고 3xx 응답은 거부한다. 환경 변수의 프록시(HTTP_PROXY 등)를 쓰지 않는다.
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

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
# 지우기를 허용하는 주소: 로컬 컴포즈의 서비스 이름과 이 컴퓨터. https · 다른 이름(클라우드 · 공유)은 막는다.
TEST_HOSTS = frozenset({"elasticsearch", "localhost", "127.0.0.1", "::1"})
BULK_CHUNK = 500


class UnsafeElasticsearch(RuntimeError):
    """시험용이 아닌 Elasticsearch에 닿으려 했다(지우기 · 리다이렉션)."""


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


def is_test_address(url, resolve=socket.getaddrinfo):
    """지워도 되는 시험용 주소인가.

    - http이고, 사용자 정보(user:pass@)가 없고, 호스트가 TEST_HOSTS 가운데 하나.
    - 그 호스트가 풀리는 주소가 모두 루프백이거나 사설(컴포즈 네트워크)이다. 풀리지 않으면 아니다.
    """
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port or 80
    except ValueError:
        return False
    if parts.scheme != "http" or parts.username or parts.password or host not in TEST_HOSTS:
        return False
    try:
        addresses = {info[4][0].split("%")[0] for info in resolve(host, port, proto=socket.IPPROTO_TCP)}
    except OSError:
        return False
    return bool(addresses) and all(
        ipaddress.ip_address(a).is_loopback or ipaddress.ip_address(a).is_private for a in addresses)


class EventStore:
    """시험용 Elasticsearch에 이벤트를 넣고 비운다."""

    def __init__(self, url=None, session=None, timeout=30, resolve=socket.getaddrinfo):
        self.url = (url or os.environ.get("ELASTICSEARCH_URL") or DEFAULT_URL).rstrip("/")
        if session is None:
            session = requests.Session()
            session.trust_env = False  # HTTP_PROXY · HTTPS_PROXY · ALL_PROXY · .netrc를 쓰지 않는다
        self.http = session
        self.timeout = timeout
        self.resolve = resolve

    def _call(self, method, path, **kwargs):
        response = self.http.request(method, self.url + path, timeout=self.timeout, allow_redirects=False, **kwargs)
        if 300 <= response.status_code < 400:  # 다른 곳으로 보내려는 응답은 따르지 않는다
            raise UnsafeElasticsearch("리다이렉션을 따르지 않는다: %s %s → %s %s" % (
                method, self.url + path, response.status_code, response.headers.get("Location")))
        response.raise_for_status()
        return response.json()

    def reachable(self):
        try:
            self._call("GET", "/")
            return True
        except requests.RequestException:
            return False

    def reset(self):
        """`events-*` 색인을 지운다. 색인 틀은 남긴다(G-05가 올린 것). 시험용 주소가 아니면 지우지 않고 막는다."""
        if not is_test_address(self.url, self.resolve):
            raise UnsafeElasticsearch("시험용 Elasticsearch가 아니라 지우지 않는다: %s" % self.url)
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
