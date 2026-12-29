"""검색 시험 도우미의 단위 시험(G08a-T-002). Elasticsearch 없이 돈다."""
import hashlib
import ipaddress
import json
import os
import socket
from datetime import datetime, timedelta, timezone

import pytest

from .events import (CLUSTER_ENV, FIELDS, REQUIRED, EventStore, UnsafeElasticsearch, find_test_target, index_for,
                     is_on_link, make_event, read_routes)

URL = "http://elasticsearch:9200"
CLUSTER = "helper-test"  # 이 시험 안에서만 쓰는 이름


@pytest.fixture(autouse=True)
def compose_environment(monkeypatch):
    """돌리는 곳의 환경에 흔들리지 않게 한다(쿠버네티스 파드에서 돌려도 같다)."""
    for name in ("KUBERNETES_SERVICE_HOST", "ELASTICSEARCH_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(CLUSTER_ENV, CLUSTER)


def test_fields_are_the_26_schema_fields_with_8_required():
    assert len(FIELDS) == 26 and len(set(FIELDS)) == 26
    assert set(REQUIRED) <= set(FIELDS) and len(REQUIRED) == 8
    assert {"user_agent", "http_headers"} <= set(FIELDS)


@pytest.mark.skipif(not os.environ.get("EVENT_SCHEMA_PATH"), reason="EVENT_SCHEMA_PATH가 없음(Document 스키마와 대조)")
def test_fields_match_document_schema():
    with open(os.environ["EVENT_SCHEMA_PATH"], encoding="utf-8") as f:
        schema = json.load(f)["fields"]
    assert tuple(schema) == FIELDS
    assert tuple(k for k, v in schema.items() if v.get("required")) == REQUIRED


def test_make_event_fills_required_and_nulls_the_rest():
    event = make_event()
    assert tuple(event) == FIELDS
    assert all(event[f] not in (None, "") for f in REQUIRED)
    assert all(event[f] is None for f in FIELDS if f not in REQUIRED)
    assert event["event_count"] == 1 and event["ingested_at"] == event["@timestamp"]


def test_default_event_ids_differ_per_call():
    assert len({make_event()["event_id"] for _ in range(50)}) == 50


def test_test_can_set_event_id_timestamp_and_ingested_at():
    fixed = "a" * 64
    event = make_event(event_id=fixed, timestamp="2026-12-14T05:00:00Z",
                       ingested_at=datetime(2026, 12, 14, 14, 0, tzinfo=timezone(timedelta(hours=9))))
    assert event["event_id"] == fixed
    assert event["@timestamp"] == "2026-12-14T05:00:00.000Z"
    assert event["ingested_at"] == "2026-12-14T05:00:00.000Z"


def test_default_event_id_is_a_test_value_not_the_normalized_id():
    """기본 식별자는 시험용 고유 값이다. 같은 원본이어도 다르고, 정규화의 계산(source_type + 줄바꿈 + raw)을 따르지 않는다.
    같은 식별자가 필요한 시험은 event_id를 직접 넘긴다."""
    a, b = make_event(raw="{}"), make_event(raw="{}")
    assert a["event_id"] != b["event_id"]
    assert hashlib.sha256(b"cloudtrail\n{}").hexdigest() not in (a["event_id"], b["event_id"])


@pytest.mark.parametrize("bad", [
    {"bogus": 1},                      # 스키마에 없는 필드
    {"event_id": "A" * 64},            # 대문자
    {"event_id": "a" * 63},            # 길이
    {"event_id": "a" * 64 + "\n"},     # 64자 뒤 줄바꿈
    {"event_id": "a" * 65},
    {"event_count": True},             # bool은 정수가 아니다
    {"event_count": 1.0},
    {"host": 123},                     # 문자열 필드에 숫자
    {"message": b"bytes"},
    {"user_agent": ["sqlmap"]},
    {"dst_port": "443"},               # 목록 필드에 문자열
    {"dst_port": 443},
    {"dst_port": {"gte": 443, "lte": 443}},             # 목록이 아닌 범위 하나
    {"dst_port": [443]},                                # 옛 모양(정수 목록 — ADR-181 전)
    {"dst_port": ["443"]},
    {"dst_port": [None]},
    {"dst_port": [{}]},
    {"dst_port": [{"gte": 443}]},                       # 한쪽이 없음
    {"dst_port": [{"lte": 443}]},
    {"dst_port": [{"gte": 20, "lte": 25, "gt": 19}]},   # 모르는 키
    {"dst_port": [{"gte": "20", "lte": "25"}]},         # 정수가 아님
    {"dst_port": [{"gte": 20, "lte": 25.0}]},
    {"dst_port": [{"gte": None, "lte": 25}]},
    {"dst_port": [{"gte": False, "lte": 25}]},          # bool은 정수가 아니다
    {"dst_port": [{"gte": 0, "lte": True}]},
    {"dst_port": [{"gte": -1, "lte": 25}]},             # 0~65535 밖
    {"dst_port": [{"gte": 0, "lte": 65536}]},
    {"dst_port": [{"gte": 25, "lte": 20}]},             # 시작이 끝보다 큼
    {"dst_port": [{"gte": 22, "lte": 22}, {"gte": 25, "lte": 20}]},  # 하나라도 틀리면 거부
    {"rule_labels": "blocked_ip"},
    {"rule_labels": [1]},
    {"dst_ip": "not-an-ip"},           # 스키마 format: ip
    {"dst_ip": 167772161},
    {"source_type": "syslog"},         # 허용 값 밖
    {"action": "block"},
    {"asset_criticality": "critical"},
    {"event_count": 2},
    {"host": ""},                      # 필수가 빔
    {"timestamp": datetime(2026, 12, 14)},  # 시간대 없음
])
def test_make_event_rejects_invalid(bad):
    with pytest.raises(ValueError):
        make_event(**bad)


def test_at_timestamp_must_be_passed_as_timestamp():
    with pytest.raises(ValueError):
        make_event(**{"@timestamp": "2026-12-14T05:00:00Z"})


@pytest.mark.parametrize("timestamp, index", [
    ("2026-12-14T14:59:59.999Z", "events-2026.12.14"),   # KST 23:59:59.999
    ("2026-12-14T15:00:00.000Z", "events-2026.12.15"),   # KST 다음 날 00:00
    ("2026-12-31T15:00:00Z", "events-2027.01.01"),       # 해 넘김
    ("2026-12-15T00:30:00+09:00", "events-2026.12.15"),
])
def test_index_is_kst_date_of_timestamp(timestamp, index):
    assert index_for(timestamp) == index


def test_valid_lists_and_types_pass():
    ports = [{"gte": 80, "lte": 80}, {"gte": 443, "lte": 443}]
    event = make_event(dst_port=ports, rule_labels=["blocked_ip"], dst_ip="2001:db8::1", user_agent="curl/8")
    assert event["dst_port"] == ports


@pytest.mark.parametrize("ports", [
    None,
    [{"gte": 20, "lte": 25}],
    [{"gte": 0, "lte": 0}],
    [{"gte": 65535, "lte": 65535}],
    [{"gte": 0, "lte": 65535}],                             # 모든 프로토콜(-1)
    [{"gte": 22, "lte": 22}, {"gte": 8000, "lte": 8100}],
])
def test_valid_port_ranges_pass(ports):
    assert make_event(dst_port=ports)["dst_port"] == ports


def resolver(*addresses):
    """elasticsearch → 주소 목록의 가짜 DNS. 주소를 주지 않으면 풀리지 않는다."""
    def resolve(host, port, family=0, proto=0):
        assert host == "elasticsearch"
        if not addresses:
            raise socket.gaierror("no such host")
        return [(family, socket.SOCK_STREAM, proto, "", (a, port)) for a in addresses]
    return resolve


def routes(*rows):
    return lambda: [(ipaddress.ip_network(n), ipaddress.ip_address(g)) for n, g in rows]


COMPOSE_DNS = resolver("172.18.0.2")
COMPOSE_ROUTES = routes(("0.0.0.0/0", "172.18.0.1"), ("172.18.0.0/16", "0.0.0.0"))


def test_compose_target_is_allowed():
    assert find_test_target(URL, COMPOSE_DNS, COMPOSE_ROUTES) == ("172.18.0.2", CLUSTER)


@pytest.mark.parametrize("url", [
    "http://localhost:9200",                # kubectl port-forward로 공용 Elasticsearch일 수 있다
    "http://127.0.0.1:9200",
    "http://[::1]:9200",
    "http://host.docker.internal:9200",     # 컨테이너에서 본 호스트 PC(포트 포워딩)
    "http://172.18.0.2:9200",
    "http://elasticsearch",                 # 포트가 다르다
    "http://elasticsearch:19200",
    "https://elasticsearch:9200",
    "http://elasticsearch:9200/prefix",
    "http://user:pw@elasticsearch:9200",
    "https://search-logs.ap-northeast-2.es.amazonaws.com",
])
def test_other_url_is_refused(url):
    with pytest.raises(UnsafeElasticsearch, match="주소가"):
        find_test_target(url, COMPOSE_DNS, COMPOSE_ROUTES)


@pytest.mark.parametrize("addresses, reason", [
    ([], "하나로 풀리지"),
    (["172.18.0.2", "172.18.0.3"], "하나로 풀리지"),
    (["172.18.0.2", "52.95.110.1"], "하나로 풀리지"),
    (["52.95.110.1"], "사설"),
    (["127.0.0.1"], "사설"),                # hosts 파일로 포트 포워딩을 가리킴
    (["0.0.0.0"], "사설"),
    (["169.254.1.1"], "사설"),
    (["10.0.12.34"], "같은 네트워크"),        # VPC의 공용 Elasticsearch(라우터를 거친다)
    (["192.168.65.254"], "같은 네트워크"),    # Docker Desktop의 host-gateway
    (["172.18.0.1"], "같은 네트워크"),        # 게이트웨이 = 호스트 PC
])
def test_name_must_resolve_to_one_neighbor(addresses, reason):
    with pytest.raises(UnsafeElasticsearch, match=reason):
        find_test_target(URL, resolver(*addresses), COMPOSE_ROUTES)


def test_narrowest_route_decides():
    ip = ipaddress.ip_address("172.18.0.2")
    assert is_on_link(ip, routes(("172.16.0.0/12", "10.0.0.1"), ("172.18.0.0/16", "0.0.0.0"))())
    assert not is_on_link(ip, routes(("172.18.0.0/16", "0.0.0.0"), ("172.18.0.0/24", "172.18.9.9"))())
    assert not is_on_link(ip, routes(("0.0.0.0/0", "0.0.0.0"))())  # 기본 경로만으로는 이웃이라 하지 않는다
    assert not is_on_link(ip, [])


def test_read_routes_parses_kernel_table(tmp_path):
    table = tmp_path / "route"
    table.write_text("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                     "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                     "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
                     "eth1\t0000A8C0\t00000000\t0000\t0\t0\t0\t0000FFFF\t0\t0\t0\n", encoding="ascii")  # 꺼진 경로
    assert read_routes(table) == COMPOSE_ROUTES()


def test_unreadable_routes_are_refused(tmp_path):
    broken = tmp_path / "broken"
    broken.write_text("header\nnot a route\n", encoding="ascii")
    for path in (tmp_path / "missing", broken):
        with pytest.raises(UnsafeElasticsearch, match="경로를 읽지"):
            find_test_target(URL, COMPOSE_DNS, lambda: read_routes(path))


@pytest.mark.parametrize("value", [None, "", "  ", "elasticsearch", "docker-cluster"])
def test_cluster_name_must_be_given_by_the_environment(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(CLUSTER_ENV)
    else:
        monkeypatch.setenv(CLUSTER_ENV, value)
    with pytest.raises(UnsafeElasticsearch, match=CLUSTER_ENV):
        find_test_target(URL, COMPOSE_DNS, COMPOSE_ROUTES)


def test_kubernetes_pod_is_refused(monkeypatch):
    """파드 안에서는 같은 이름 · 사설 주소라도 공용 Elasticsearch일 수 있다."""
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "172.20.0.1")
    with pytest.raises(UnsafeElasticsearch, match="쿠버네티스"):
        find_test_target(URL, COMPOSE_DNS, COMPOSE_ROUTES)


def identity(cluster=CLUSTER, published="172.18.0.2:9200"):
    return {"cluster_name": cluster, "nodes": {"n1": {"http": {"publish_address": published}}}}


class FakeSession:
    """요청을 적어 두고 정해 둔 응답을 준다. 자기 정보를 묻는 요청은 identified에 따로 적는다."""

    def __init__(self, response=None, status=200, headers=None, identity=identity()):
        self.calls = []
        self.identified = []
        self.identity = identity
        self.response = response or {"errors": False, "items": []}
        self.status = status
        self.headers = headers or {}

    def request(self, method, url, **kwargs):
        asked = url.endswith("/_nodes/_local/http")
        (self.identified if asked else self.calls).append((method, url, kwargs))
        session = self

        class Response:
            status_code = 200 if asked else session.status
            headers = session.headers

            def raise_for_status(self):
                pass

            def json(self):
                return session.identity if asked else session.response
        return Response()


def store(session, url=URL):
    return EventStore(url, session=session, resolve=COMPOSE_DNS, routes=COMPOSE_ROUTES)


CALLS = {
    "reset": lambda s: s.reset(),
    "insert": lambda s: s.insert(make_event()),
    "count": lambda s: s.count(),
    "find": lambda s: s.find("a" * 64),
    "reachable": lambda s: s.reachable(),
}
each_call = pytest.mark.parametrize("call", CALLS.values(), ids=CALLS.keys())


@each_call
def test_unsafe_address_gets_no_request_at_all(call):
    session = FakeSession()
    for bad in (store(session, "http://localhost:9200"),
                EventStore(URL, session=session, resolve=resolver("10.0.12.34"), routes=COMPOSE_ROUTES)):
        with pytest.raises(UnsafeElasticsearch):
            call(bad)
    assert session.identified == [] and session.calls == []


@each_call
@pytest.mark.parametrize("answer", [
    identity(cluster="shared"),
    identity(published="10.0.12.34:9200"),       # 같은 네트워크의 포트 포워딩 · 프록시 뒤에 있는 Elasticsearch
    identity(published="172.18.0.2:9201"),
    {"cluster_name": CLUSTER, "nodes": {}},
    {"cluster_name": CLUSTER, "nodes": {"n1": {}}},
    {}, [], None,
], ids=["other-cluster", "relayed", "other-port", "no-node", "no-http", "empty", "list", "null"])
def test_unidentified_elasticsearch_gets_only_the_question(call, answer):
    session = FakeSession(identity=answer)
    with pytest.raises(UnsafeElasticsearch):
        call(store(session))
    assert [(m, u) for m, u, _ in session.identified] == [("GET", "http://172.18.0.2:9200/_nodes/_local/http")]
    assert session.calls == []


def test_publish_address_may_carry_a_host_name():
    session = FakeSession(identity=identity(published="elasticsearch/172.18.0.2:9200"))
    store(session).reset()
    assert len(session.calls) == 1


def test_name_is_resolved_once_and_every_request_goes_to_that_ip():
    """확인한 뒤 DNS가 바뀌어도 확인한 IP로만 간다."""
    answers = [["172.18.0.2"], ["10.0.12.34"]]
    asked = []

    def changing(*args, **kwargs):
        asked.append(args)
        return resolver(*answers[min(len(asked), 2) - 1])(*args, **kwargs)
    session = FakeSession()
    s = EventStore(URL, session=session, resolve=changing, routes=COMPOSE_ROUTES)
    s.reset()
    s.insert(make_event())
    assert len(asked) == 1 and len(session.identified) == 1
    assert [u for _, u, _ in session.calls] == ["http://172.18.0.2:9200/events-*", "http://172.18.0.2:9200/_bulk"]


def test_errors_do_not_show_credentials_in_url():
    with pytest.raises(UnsafeElasticsearch) as refused:
        store(FakeSession(), "http://someone:s3cret@elasticsearch:9200").reset()
    session = FakeSession(status=307, headers={"Location": "http://someone:s3cret@shared.example:9200/"})
    with pytest.raises(UnsafeElasticsearch) as redirected:
        store(session).reset()
    for e in (refused, redirected):
        assert "s3cret" not in str(e.value) and "someone" not in str(e.value)


def test_reset_deletes_only_events_indices_without_following_redirects():
    session = FakeSession({"acknowledged": True})
    store(session).reset()
    [(method, url, kwargs)] = session.calls
    assert (method, url) == ("DELETE", "http://172.18.0.2:9200/events-*")
    assert kwargs["allow_redirects"] is False


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_3xx_is_refused(status):
    session = FakeSession(status=status, headers={"Location": "http://shared.example:9200/events-*"})
    with pytest.raises(UnsafeElasticsearch, match=str(status)):
        store(session).reset()
    with pytest.raises(UnsafeElasticsearch):
        store(session).insert(make_event())


def test_default_session_ignores_proxy_environment():
    assert EventStore(URL).http.trust_env is False


def test_insert_bulks_by_kst_index_with_event_id_and_refresh():
    session = FakeSession()
    a = make_event(timestamp="2026-12-14T14:59:59Z")
    b = make_event(timestamp="2026-12-14T15:00:00Z")
    indices = store(session).insert([a, b])
    assert indices == ["events-2026.12.14", "events-2026.12.15"]
    [(method, url, kwargs)] = session.calls
    assert (method, url) == ("POST", "http://172.18.0.2:9200/_bulk")
    assert kwargs["params"] == {"refresh": "true"} and kwargs["allow_redirects"] is False
    lines = [json.loads(line) for line in kwargs["data"].decode("utf-8").splitlines()]
    assert lines == [{"index": {"_index": "events-2026.12.14", "_id": a["event_id"]}}, a,
                     {"index": {"_index": "events-2026.12.15", "_id": b["event_id"]}}, b]


def test_insert_splits_large_batches():
    session = FakeSession()
    store(session).insert([make_event() for _ in range(1200)])
    assert [len(c[2]["data"].splitlines()) // 2 for c in session.calls] == [500, 500, 200]


def test_insert_raises_when_a_document_is_rejected():
    error = {"type": "strict_dynamic_mapping_exception"}
    session = FakeSession({"errors": True, "items": [{"index": {"status": 400, "error": error}}]})
    with pytest.raises(RuntimeError, match="strict_dynamic_mapping_exception"):
        store(session).insert(make_event())


def test_insert_checks_raw_dicts_too():
    event = make_event()
    with pytest.raises(ValueError):
        store(FakeSession()).insert(dict(event, bogus="x"))
    with pytest.raises(ValueError):
        store(FakeSession()).insert(dict(event, event_count=True))
    with pytest.raises(ValueError):
        store(FakeSession()).insert(dict(event, dst_port=[443]))
