"""G08a-T-004 — 조건 거르기 `GET /events`. 인수조건은 앞의 세 시험이고, 나머지는 개발 테스트다."""
from datetime import datetime, timedelta, timezone

import pytest

from .events import iso, make_event

RANGE = {"from": "2026-12-14T05:00:00Z", "to": "2026-12-14T06:00:00Z"}
IN_RANGE = "2026-12-14T05:30:00Z"


@pytest.fixture
def last_hour():
    """최근 1시간의 기간과, 그 안의 시각을 차례로 주는 함수."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=1)
    return {"from": iso(start), "to": iso(now)}, lambda i: start + timedelta(minutes=1 + i)


def ids(response):
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] == len(body["items"])  # 이 파일의 시험은 모두 한 쪽 안이다
    return [item["event_id"] for item in body["items"]]


def newest_first(events):
    return [e["event_id"] for e in reversed(events)]


def test_search_filters_by_source(search, events, last_hour):
    period, at = last_hour
    stored = [make_event(timestamp=at(i), source_type="cloudtrail" if i % 3 == 0 else "aws_waf") for i in range(30)]
    events.insert(stored)  # cloudtrail 10건 · aws_waf 20건이 섞여 있다

    res = search(**period, source_type="aws_waf")

    assert ids(res) == newest_first([e for e in stored if e["source_type"] == "aws_waf"])
    assert res.json()["total"] == 20
    assert {item["source_type"] for item in res.json()["items"]} == {"aws_waf"}


def test_search_filters_combine_with_and(search, events, last_hour):
    period, at = last_hour
    A, B, u, v, a, b = "203.0.113.1", "203.0.113.2", "u", "v", "111111111111", "222222222222"
    rows = [(A, u, a), (A, u, a), (A, v, a), (B, u, a), (A, u, b)]
    stored = [make_event(timestamp=at(i), src_ip=ip, user=user, cloud_account=account)
              for i, (ip, user, account) in enumerate(rows)]
    events.insert(stored)

    res = search(**period, src_ip=A, user=u, cloud_account=a)

    assert ids(res) == newest_first(stored[:2])
    assert {(i["src_ip"], i["user"], i["cloud_account"]) for i in res.json()["items"]} == {(A, u, a)}


def test_search_filters_by_actor(search, events, last_hour):
    period, at = last_hour
    stored = [make_event(timestamp=at(i), user=user) for i, user in enumerate("ABAAB")]
    events.insert(stored)

    res = search(**period, user="A")

    assert ids(res) == newest_first([e for e in stored if e["user"] == "A"])
    assert res.json()["total"] == 3 and {item["user"] for item in res.json()["items"]} == {"A"}


def test_each_condition_is_combined_with_the_others_and_the_range(search, events):
    """조건 넷 가운데 하나만 다르거나 비어 있거나 기간 밖이면 나오지 않는다."""
    wanted = {"source_type": "aws_waf", "src_ip": "203.0.113.1", "user": "u", "cloud_account": "012345678901"}
    match = make_event(timestamp=IN_RANGE, **wanted)
    others = [make_event(timestamp=IN_RANGE, **{**wanted, **change}) for change in (
        {"source_type": "web"}, {"src_ip": "203.0.113.2"}, {"user": "v"}, {"cloud_account": "12345678901"},
        {"src_ip": None}, {"user": None}, {"cloud_account": None})]
    outside = make_event(timestamp="2026-12-14T06:00:00Z", **wanted)
    events.insert(match, others, outside)

    assert ids(search(**RANGE, **wanted)) == [match["event_id"]]
    assert len(ids(search(**RANGE))) == 8  # 조건이 없으면 기간 안의 모두


@pytest.mark.parametrize("field", ["src_ip", "user", "cloud_account"])
def test_value_must_be_exactly_the_same(search, events, field):
    """대소문자 · 빈칸 · 일부만 같은 값 · 와일드카드로는 찾지 않는다."""
    stored = {value: make_event(timestamp=IN_RANGE, **{field: value})
              for value in ("Admin-1", "admin-1", "Admin", "Admin-1 ", " Admin-1", "Admin-10", "*")}
    events.insert(list(stored.values()))

    for value, event in stored.items():
        assert ids(search(**RANGE, **{field: value})) == [event["event_id"]], value
    for value in ("Adm*", "admin", "1", "Admin-1 OR admin-1"):
        assert ids(search(**RANGE, **{field: value})) == [], value


@pytest.mark.parametrize("src_ip", ["cloudformation.amazonaws.com", "AWS Internal", "2001:db8::1", "2001:DB8:0::1", "10.0.0.0/8"])
def test_source_is_found_as_written_even_if_not_an_ip(search, events, src_ip):
    event = make_event(timestamp=IN_RANGE, src_ip=src_ip)
    events.insert(event, make_event(timestamp=IN_RANGE, src_ip="10.0.0.1"), make_event(timestamp=IN_RANGE))

    res = search(**RANGE, src_ip=src_ip)
    assert ids(res) == [event["event_id"]] and res.json()["items"][0]["src_ip"] == src_ip


@pytest.mark.parametrize("user", ["arn:aws:sts::111111111111:assumed-role/Admin/a+b@example.test", "100%&x=1#?", "김 요원", 'a"\\b'])
def test_special_characters_reach_the_store_unchanged(search, events, user):
    event = make_event(timestamp=IN_RANGE, user=user)
    events.insert(event, make_event(timestamp=IN_RANGE, user="a b"))

    assert ids(search(**RANGE, user=user)) == [event["event_id"]]
