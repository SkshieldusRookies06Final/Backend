"""G08a-T-003 — 기간 검색 `GET /events`. 인수조건은 첫 시험 하나이고, 나머지는 태스크의 개발 테스트다."""
from datetime import datetime, timedelta, timezone

from .events import iso, make_event


def ids(response):
    return [item["event_id"] for item in response.json()["items"]]


def test_search_by_range_returns_events(search, events):
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=1)
    stored = [make_event(timestamp=start + timedelta(minutes=2 * i)) for i in range(30)]  # 1시간 전 ~ 2분 전
    events.insert(stored[::2], stored[1::2])  # 넣은 차례가 시각 차례와 다르게

    res = search(**{"from": iso(start), "to": iso(now)})

    assert res.status_code == 200
    body = res.json()
    assert (body["total"], body["page"], body["size"]) == (30, 1, 20)
    assert ids(res) == [e["event_id"] for e in reversed(stored)][:20]


def test_range_crossing_kst_midnight_reads_both_indices(search, events):
    before = make_event(timestamp="2026-12-14T14:59:59.999Z")  # 한국 12월 14일
    after = make_event(timestamp="2026-12-14T15:00:00.000Z")   # 한국 12월 15일
    assert events.insert(before, after) == ["events-2026.12.14", "events-2026.12.15"]

    both = search(**{"from": "2026-12-14T14:00:00Z", "to": "2026-12-14T16:00:00Z"})
    assert both.json()["total"] == 2 and ids(both) == [after["event_id"], before["event_id"]]
    # UTC로는 같은 14일이지만 한국 날짜 15일의 색인에 있다.
    assert ids(search(**{"from": "2026-12-14T15:00:00Z", "to": "2026-12-14T16:00:00Z"})) == [after["event_id"]]


def test_from_is_included_and_to_is_excluded(search, events):
    at_from = make_event(timestamp="2026-12-14T05:00:00.000Z")
    last = make_event(timestamp="2026-12-14T05:59:59.999Z")
    outside = [make_event(timestamp="2026-12-14T04:59:59.999Z"), make_event(timestamp="2026-12-14T06:00:00.000Z")]
    events.insert(at_from, last, outside)

    res = search(**{"from": "2026-12-14T05:00:00Z", "to": "2026-12-14T06:00:00Z"})
    assert res.json()["total"] == 2 and ids(res) == [last["event_id"], at_from["event_id"]]


def test_missing_indices_in_range_are_skipped(search, events):
    first = make_event(timestamp="2026-12-10T05:00:00Z")
    last = make_event(timestamp="2026-12-14T05:00:00Z")
    events.insert(first, last)  # 사이의 날짜에는 색인이 없다

    res = search(**{"from": "2026-12-09T00:00:00Z", "to": "2026-12-15T00:00:00Z"})
    assert res.status_code == 200
    assert res.json()["total"] == 2 and ids(res) == [last["event_id"], first["event_id"]]


def test_no_index_in_range_is_empty_200(search, events):
    events.insert(make_event(timestamp="2026-12-14T05:00:00Z"))  # 기간 밖의 색인만 있다

    res = search(**{"from": "2026-12-01T00:00:00Z", "to": "2026-12-02T00:00:00Z"})
    assert res.status_code == 200
    assert res.json() == {"total": 0, "page": 1, "size": 20, "items": []}


def test_same_timestamp_is_ordered_by_event_id_desc(search, events):
    same = [make_event(timestamp="2026-12-14T05:00:00Z", event_id=c * 64) for c in "3f0a9"]
    events.insert(same)

    res = search(**{"from": "2026-12-14T05:00:00Z", "to": "2026-12-14T05:00:01Z"})
    assert ids(res) == [c * 64 for c in "fa930"]


def test_total_is_exact_above_10000(search, events):
    events.insert([make_event(timestamp="2026-12-14T05:00:00Z") for _ in range(10_001)])

    assert search(**{"from": "2026-12-14T05:00:00Z", "to": "2026-12-14T06:00:00Z"}).json()["total"] == 10_001
