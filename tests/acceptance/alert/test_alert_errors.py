"""G-07d — 잘못된 알림 목록 조회는 오류로 알린다. 시험 이름은 스토리 파일(G-07d)의 인수조건과 같다.

test_alert_store_down_is_503은 PostgreSQL을 내렸다 올린다. 호스트에서 돌린다(G07a-T-003):
    sh tests/acceptance/alert/run_with_host.sh -k test_alert_store_down_is_503
그냥 돌리면 이 시험만 건너뛴다.
"""
import time


def test_alert_invalid_filter_is_400(alerts, as_agent, agent_a):
    alerts.add("P1")

    res = as_agent(agent_a, "/alerts?status=PENDING")

    assert res.status_code == 400
    assert res.json()["code"] == "INVALID_PARAM"


def test_alert_invalid_priority_filter_is_400(alerts, as_agent, agent_a):
    res = as_agent(agent_a, "/alerts?priority=P4")

    assert res.status_code == 400
    assert res.json()["code"] == "INVALID_PARAM"


def test_alert_store_down_is_503(host, as_agent, agent_a):
    host.stop("postgres")

    res = as_agent(agent_a, "/alerts")

    assert res.status_code == 503
    assert res.json()["code"] == "STORE_UNAVAILABLE"

    # 다음 시험을 위해 PostgreSQL을 올리고, 목록이 다시 되는 것까지 기다린다
    host.start("postgres")
    until = time.monotonic() + 60
    while as_agent(agent_a, "/alerts").status_code != 200:
        assert time.monotonic() < until, "PostgreSQL을 올린 뒤 60초 안에 목록이 돌아오지 않았다"
        time.sleep(1)


def test_alert_requires_token(gateway):
    listing = gateway.get("/alerts")
    assert listing.status_code == 401
    assert listing.json()["code"] == "UNAUTHORIZED"

    # 인증 없이 스트림에 연결한다. 게이트웨이가 서비스로 보내기 전에 거절하므로 스트림 기능이 없어도 401이다.
    stream = gateway.get("/alerts/stream", headers={"Accept": "text/event-stream"}, stream=True)
    try:
        assert stream.status_code == 401
        assert stream.json()["code"] == "UNAUTHORIZED"
    finally:
        stream.close()
