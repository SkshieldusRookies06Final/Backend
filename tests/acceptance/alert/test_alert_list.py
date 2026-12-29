"""G-07c — 관제 메인의 알림 목록이 위험 등급 순으로 보인다. 시험 이름은 스토리 파일(G-07c)의 인수조건과 같다."""
from datetime import timedelta

from .conftest import T, ids


def test_alert_list_orders_by_priority_then_occurred_at(alerts, as_agent, agent_a):
    p2 = alerts.add("P2", T + timedelta(minutes=5))
    p1_early = alerts.add("P1", T)
    p1_late = alerts.add("P1", T + timedelta(minutes=3))

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 200
    assert ids(res) == [p1_late, p1_early, p2]


def test_alert_summary_counts_by_priority(alerts, as_agent, agent_a, agent_b):
    alerts.add("P1", T)
    alerts.add("P1", T)
    alerts.add("P2", T)
    alerts.add("P2", T, created_at=T)  # 최근 창(60분)보다 먼저 저장된 것
    alerts.ack("P2", T, agent_b)
    alerts.closed("P1", T, agent_b)

    res = as_agent(agent_a, "/alerts/summary")

    assert res.status_code == 200
    body = res.json()
    assert body["open_by_priority"] == {"P1": 2, "P2": 3, "P3": 0}
    assert body["open_by_status"] == {"NEW": 4, "ACK": 1}
    assert body["recent_by_priority"] == {"P1": 3, "P2": 2, "P3": 0}


def test_alert_list_includes_probability_field(alerts, as_agent, agent_a):
    empty = alerts.add("P1", T)
    filled = alerts.add("P1", T - timedelta(minutes=1), probability=0.87)

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 200
    by_id = {item["id"]: item for item in res.json()["items"]}
    assert "ml_probability" in by_id[empty] and by_id[empty]["ml_probability"] is None
    assert by_id[filled]["ml_probability"] == 0.87


def test_alert_list_includes_rule_name(alerts, as_agent, agent_a):
    alerts.rule("R-002", "루트 계정 사용")
    known = alerts.add("P1", T, rule_id="R-002")
    unknown = alerts.add("P1", T - timedelta(minutes=1), rule_id="R-999")

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 200
    by_id = {item["id"]: item for item in res.json()["items"]}
    assert by_id[known]["rule_name"] == "루트 계정 사용"
    assert by_id[unknown]["rule_name"] == "R-999"
    assert "title" not in by_id[known] and "title" not in by_id[unknown]


def test_alert_list_shows_acked_only_to_assignee(alerts, as_agent, agent_a, agent_b):
    fresh = alerts.add("P1", T)
    acked_by_a = alerts.ack("P1", T - timedelta(seconds=1), agent_a)
    alerts.ack("P1", T - timedelta(seconds=2), agent_b)

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 200
    assert ids(res) == [fresh, acked_by_a]


def test_alert_list_closed_visible_to_all(alerts, as_agent, agent_a, agent_b):
    closed_by_b = alerts.closed("P1", T, agent_b)

    res = as_agent(agent_a, "/alerts?status=CLOSED")

    assert res.status_code == 200
    assert ids(res) == [closed_by_b]


def test_alert_list_default_open_only(alerts, as_agent, agent_a):
    fresh = alerts.add("P1", T)
    acked_by_a = alerts.ack("P1", T - timedelta(seconds=1), agent_a)
    alerts.closed("P1", T - timedelta(seconds=2), agent_a, "BENIGN")

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 200
    assert ids(res) == [fresh, acked_by_a]


def test_alert_list_filters_by_priority(alerts, as_agent, agent_a):
    p1 = alerts.add("P1", T)
    alerts.add("P2", T)
    alerts.add("P3", T)

    res = as_agent(agent_a, "/alerts?priority=P1")

    assert res.status_code == 200
    assert ids(res) == [p1]


def test_alert_list_capped_at_limit(alerts, as_agent, agent_a):
    # P2 50건과 P1 51건. 앞 100건은 P1 51건(늦은 순) 뒤에 P2 49건(늦은 순)이고 가장 이른 P2 하나가 빠진다.
    p2 = [alerts.add("P2", T + timedelta(seconds=i)) for i in range(50)]
    p1 = [alerts.add("P1", T + timedelta(seconds=i)) for i in range(51)]

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 200
    assert res.json()["total"] == 101
    assert ids(res) == list(reversed(p1)) + list(reversed(p2))[:49]
