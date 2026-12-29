"""검색 시험 도우미를 로컬 시험용 Elasticsearch에 대고 본다(G08a-T-002). `events` 픽스처가 시험마다 `events-*`를 비운다."""
from .events import index_for, make_event


def test_inserted_event_is_in_kst_index_and_searchable_at_once(events):
    event = make_event(timestamp="2026-12-14T15:00:00Z", source_type="aws_waf", src_ip="203.0.113.7",
                       user_agent="sqlmap/1.8", http_headers="Host: example.test", rule_labels=["blocked_ip"],
                       dst_port=[{"gte": 20, "lte": 25}, {"gte": 443, "lte": 443}])
    assert events.insert(event) == ["events-2026.12.15"]
    assert events.find(event["event_id"]) == [("events-2026.12.15", event)]


def test_kst_date_boundary_splits_indices(events):
    before = make_event(timestamp="2026-12-14T14:59:59.999Z")
    after = make_event(timestamp="2026-12-14T15:00:00.000Z")
    events.insert(before, after)
    assert events.find(before["event_id"])[0][0] == "events-2026.12.14"
    assert events.find(after["event_id"])[0][0] == "events-2026.12.15"


def test_bulk_insert_of_250_is_counted_at_once(events):
    batch = [make_event(timestamp="2026-12-14T05:00:00Z") for _ in range(250)]
    events.insert(batch)
    assert events.count() == 250
    assert events.count(index_for("2026-12-14T05:00:00Z")) == 250


def test_same_event_id_overwrites(events):
    first = make_event(event_id="b" * 64, timestamp="2026-12-14T05:00:00Z", ingested_at="2026-12-14T05:00:01Z")
    again = make_event(event_id="b" * 64, timestamp="2026-12-14T05:00:00Z", ingested_at="2026-12-14T05:10:00Z")
    events.insert(first)
    events.insert(again)
    assert events.find("b" * 64) == [("events-2026.12.14", again)]


def test_reset_leaves_no_events(events):
    events.insert(make_event(), make_event(timestamp="2026-12-01T00:00:00Z"))
    assert events.count() == 2
    events.reset()
    assert events.count() == 0
