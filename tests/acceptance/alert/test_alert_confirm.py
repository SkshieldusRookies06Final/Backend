"""G-19b — 새 알림을 연 요원이 담당 요원이 된다. 시험 이름은 스토리 파일(G-19b)의 인수조건과 같다."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

from .conftest import T

ROUNDS = 20  # 두 요청이 실제로 겹치도록 알림을 바꿔 가며 여러 번 한다


def fresh(alerts):
    """NEW 알림과 상태 변경 이력 첫 줄."""
    alert_id = alerts.add("P1", T)
    alerts.history(alert_id, None, "NEW", "SYSTEM", T + timedelta(seconds=3))
    return alert_id


def test_alert_open_moves_new_to_ack(alerts, as_agent, confirm, agent_a):
    alert_id = fresh(alerts)

    res = confirm(agent_a, alert_id)

    assert res.status_code == 200
    body = res.json()
    assert (body["status"], body["assignee_id"]) == ("ACK", agent_a)
    assert len(body["history"]) == 2
    last = body["history"][-1]
    assert (last["from_status"], last["to_status"], last["changed_by"]) == ("NEW", "ACK", agent_a)
    assert as_agent(agent_a, f"/alerts/{alert_id}").json() == body


def test_alert_open_concurrent_first_wins(alerts, as_agent, confirm, agent_a, agent_b):
    with ThreadPoolExecutor(2) as pool:
        for _ in range(ROUNDS):
            alert_id = fresh(alerts)
            start = Barrier(2)

            def open_as(agent):
                start.wait()
                return agent, confirm(agent, alert_id)

            results = dict(pool.map(open_as, (agent_a, agent_b)))

            assert sorted(r.status_code for r in results.values()) == [200, 409]
            winner, loser = sorted(results, key=lambda agent: results[agent].status_code)
            assert results[loser].json()["code"] == "INVALID_TRANSITION"
            after = as_agent(winner, f"/alerts/{alert_id}").json()
            assert (after["status"], after["assignee_id"]) == ("ACK", winner)
            assert [(h["to_status"], h["changed_by"]) for h in after["history"]] == [("NEW", "SYSTEM"), ("ACK", winner)]
