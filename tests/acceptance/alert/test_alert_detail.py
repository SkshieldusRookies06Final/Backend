"""G-19a — 요원이 알림을 열어 근거와 상태 변경 이력을 본다. 시험 이름은 스토리 파일(G-19a)의 인수조건과 같다."""
from datetime import timedelta

from .conftest import T


def opened(alerts, agent):
    """그 요원이 담당 요원인 ACK 알림과 상태 변경 이력 2줄."""
    alert_id = alerts.ack("P1", T, agent)
    alerts.history(alert_id, None, "NEW", "SYSTEM", T + timedelta(seconds=3))
    alerts.history(alert_id, "NEW", "ACK", agent, T + timedelta(minutes=5))
    return alert_id


def test_alert_detail_has_evidence_query_and_history(alerts, as_agent, agent_a):
    alert_id = opened(alerts, agent_a)

    res = as_agent(agent_a, f"/alerts/{alert_id}")

    assert res.status_code == 200
    body = res.json()
    assert body["id"] == alert_id
    assert body["evidence"] == {
        "group": {"src_ip": "203.0.113.7"},
        "source_type": "aws_waf",
        "from": "2026-12-14T09:30:00Z",
        "to": "2026-12-14T10:30:00Z",
    }
    assert body["history"] == [
        {"from_status": None, "to_status": "NEW", "memo": None, "changed_by": "SYSTEM",
         "changed_at": "2026-12-14T10:00:03Z"},
        {"from_status": "NEW", "to_status": "ACK", "memo": None, "changed_by": agent_a,
         "changed_at": "2026-12-14T10:05:00Z"},
    ]


def test_alert_unknown_id_is_404(alerts, as_agent, agent_a):
    res = as_agent(agent_a, "/alerts/999999999")

    assert res.status_code == 404
    assert res.json()["code"] == "NOT_FOUND"


def test_alert_detail_of_others_ack_is_404(alerts, as_agent, agent_a, agent_b):
    alert_id = opened(alerts, agent_a)
    before = as_agent(agent_a, f"/alerts/{alert_id}").json()

    res = as_agent(agent_b, f"/alerts/{alert_id}")

    assert res.status_code == 404
    assert res.json()["code"] == "NOT_FOUND"
    after = as_agent(agent_a, f"/alerts/{alert_id}").json()
    assert after == before
    assert (after["status"], after["assignee_id"], len(after["history"])) == ("ACK", agent_a, 2)


def test_alert_detail_includes_probability(alerts, as_agent, agent_a):
    empty = alerts.add("P1", T, status="ACK", assignee=agent_a)
    filled = alerts.add("P1", T, status="ACK", assignee=agent_a, probability=0.87)

    first = as_agent(agent_a, f"/alerts/{empty}")
    second = as_agent(agent_a, f"/alerts/{filled}")

    assert (first.status_code, second.status_code) == (200, 200)
    assert "ml_probability" in first.json() and first.json()["ml_probability"] is None
    assert second.json()["ml_probability"] == 0.87
