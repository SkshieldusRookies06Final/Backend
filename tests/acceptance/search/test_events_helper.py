"""검색 시험 도우미의 단위 시험(G08a-T-002). Elasticsearch 없이 돈다."""
import hashlib
import json
import os
import socket
from datetime import datetime, timedelta, timezone

import pytest

from .events import (FIELDS, REQUIRED, EventStore, UnsafeElasticsearch, index_for, is_test_address,
                     make_event)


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


def resolver(table):
    """이름 → 주소 목록의 가짜 DNS. 표에 없으면 풀리지 않는다."""
    def resolve(host, port, proto=0):
        if host not in table:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, proto, "", (a, port))
                for a in table[host]]
    return resolve


LOCAL_DNS = resolver({"elasticsearch": ["172.18.0.2"], "localhost": ["127.0.0.1", "::1"],
                      "127.0.0.1": ["127.0.0.1"], "::1": ["::1"]})


@pytest.mark.parametrize("url, ok", [
    ("http://elasticsearch:9200", True),
    ("http://localhost:9200", True),
    ("http://127.0.0.1:9200/", True),
    ("http://[::1]:9200", True),
    ("https://elasticsearch:9200", False),
    ("https://search-logs.ap-northeast-2.es.amazonaws.com", False),
    ("http://es.shared.example:9200", False),
    ("http://10.0.0.5:9200", False),
    ("http://user:pw@elasticsearch:9200", False),   # 사용자 정보가 든 주소
    ("http://elasticsearch:notaport", False),
])
def test_only_local_test_addresses_may_be_reset(url, ok):
    assert is_test_address(url, LOCAL_DNS) is ok


@pytest.mark.parametrize("table", [
    {"elasticsearch": ["52.95.110.1"]},                  # 허용한 이름이 공인 주소로 풀림(클라우드 · 공유)
    {"elasticsearch": ["172.18.0.2", "52.95.110.1"]},    # 하나라도 공인이면 아니다
    {"elasticsearch": []},
    {},                                                  # 풀리지 않음
])
def test_allowed_name_must_resolve_only_to_private_or_loopback(table):
    assert is_test_address("http://elasticsearch:9200", resolver(table)) is False


def test_real_resolver_accepts_loopback():
    assert is_test_address("http://127.0.0.1:9200")


class FakeSession:
    """요청을 적어 두고 정해 둔 응답을 준다."""

    def __init__(self, response=None, status=200, headers=None):
        self.calls = []
        self.response = response or {"errors": False, "items": []}
        self.status = status
        self.headers = headers or {}

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        session = self

        class Response:
            status_code = session.status
            headers = session.headers

            def raise_for_status(self):
                pass

            def json(self):
                return session.response
        return Response()


def store(session, url="http://elasticsearch:9200"):
    return EventStore(url, session=session, resolve=LOCAL_DNS)


def test_reset_refuses_non_test_address_without_calling():
    session = FakeSession()
    with pytest.raises(UnsafeElasticsearch):
        store(session, "https://search-logs.ap-northeast-2.es.amazonaws.com").reset()
    with pytest.raises(UnsafeElasticsearch):
        EventStore("http://elasticsearch:9200", session=session, resolve=resolver({"elasticsearch": ["52.95.110.1"]})).reset()
    assert session.calls == []


def test_reset_deletes_only_events_indices_without_following_redirects():
    session = FakeSession({"acknowledged": True})
    store(session).reset()
    [(method, url, kwargs)] = session.calls
    assert (method, url) == ("DELETE", "http://elasticsearch:9200/events-*")
    assert kwargs["allow_redirects"] is False


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_3xx_is_refused(status):
    session = FakeSession(status=status, headers={"Location": "http://shared.example:9200/events-*"})
    with pytest.raises(UnsafeElasticsearch, match=str(status)):
        store(session).reset()
    with pytest.raises(UnsafeElasticsearch):
        store(session).insert(make_event())


def test_default_session_ignores_proxy_environment():
    assert EventStore("http://elasticsearch:9200").http.trust_env is False


def test_insert_bulks_by_kst_index_with_event_id_and_refresh():
    session = FakeSession()
    a = make_event(timestamp="2026-12-14T14:59:59Z")
    b = make_event(timestamp="2026-12-14T15:00:00Z")
    indices = store(session).insert([a, b])
    assert indices == ["events-2026.12.14", "events-2026.12.15"]
    [(method, url, kwargs)] = session.calls
    assert (method, url) == ("POST", "http://elasticsearch:9200/_bulk")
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
