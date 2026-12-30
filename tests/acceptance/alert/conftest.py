"""알림 목록 · 요약 시험이 같이 쓰는 도우미(G-07c · G-07d).

알림은 "시험 준비로 DB에 직접 넣은" 것이다. 관리 계정으로 alert.alerts에 넣고, 시험마다 두 테이블을 비우고 시작한다.
요원의 토큰은 시험 코드가 JWT_SECRET으로 직접 서명해 만든다(G-02의 지난 토큰 시험과 같은 방법).
G07a-T-003의 시험 도우미가 들어오면 그것으로 바꾼다.
"""
import json
import os
import time
import uuid
from datetime import datetime, timezone

import jwt
import pytest

T = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)


def agent_headers(agent):
    now = int(time.time())
    token = jwt.encode({"sub": agent, "iat": now, "exp": now + 3600}, os.environ["JWT_SECRET"], algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def agent_a():
    return "a" + uuid.uuid4().hex[:12]


@pytest.fixture
def agent_b():
    return "b" + uuid.uuid4().hex[:12]


@pytest.fixture
def as_agent(gateway):
    """요원 한 명의 토큰으로 게이트웨이를 부른다."""
    return lambda agent, path: gateway.get(path, headers=agent_headers(agent))


@pytest.fixture
def confirm(gateway):
    """화면이 NEW 알림을 열 때처럼 확인을 부른다(G-19b)."""
    return lambda agent, alert_id: gateway.request(
        "PATCH", f"/alerts/{alert_id}", json={"status": "ACK"}, headers=agent_headers(agent))


class Alerts:
    def __init__(self, query):
        self.query = query

    def reset(self):
        self.query("DELETE FROM alert.alert_history RETURNING id")  # 공용 query는 결과를 읽는다
        self.query("DELETE FROM alert.alerts RETURNING id")

    def rule(self, rule_id, name):
        """규칙 테이블의 필수 열(G-01 01_detect_rules.sql)을 채워 넣는다. 알림 서비스는 id · name만 읽는다."""
        self.query("INSERT INTO detect.detect_rules (id, name, engine, source_types, condition, priority, group_by) "
                   "VALUES (%s, %s, 'simple', ARRAY['cloudtrail'], '{}'::jsonb, 'P1', 'src_ip') "
                   "ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name RETURNING id", rule_id, name)

    def add(self, priority="P1", occurred_at=T, status="NEW", assignee=None, verdict=None,
            probability=None, rule_id="R-001", created_at=None):
        """ck_alerts_status_columns를 지켜 넣는다: ACK는 담당 요원, CLOSED는 담당 요원과 판정이 있다."""
        return self.query(
            """INSERT INTO alert.alerts (detection_id, rule_id, engine, source_type, priority, group_key,
                   matched_rules, occurred_at, detected_at, status, assignee_id, verdict, ml_probability, created_at)
               VALUES (%s, %s, 'simple', 'aws_waf', %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s,
                       COALESCE(%s, now()))
               RETURNING id""",
            uuid.uuid4().hex + uuid.uuid4().hex, rule_id, priority, json.dumps({"src_ip": "203.0.113.7"}),
            json.dumps([rule_id]), occurred_at, occurred_at, status, assignee, verdict, probability,
            created_at)[0][0]

    def ack(self, priority, occurred_at, agent):
        return self.add(priority, occurred_at, status="ACK", assignee=agent)

    def closed(self, priority, occurred_at, agent, verdict="TRUE_POSITIVE"):
        return self.add(priority, occurred_at, status="CLOSED", assignee=agent, verdict=verdict)

    def history(self, alert_id, from_status, to_status, changed_by, changed_at, memo=None):
        """상태 변경 이력 한 줄을 직접 넣는다(G-19a)."""
        self.query("INSERT INTO alert.alert_history (alert_id, from_status, to_status, memo, changed_by, changed_at) "
                   "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                   alert_id, from_status, to_status, memo, changed_by, changed_at)


@pytest.fixture
def alerts(query):
    a = Alerts(query)
    a.reset()
    return a


def ids(res):
    return [item["id"] for item in res.json()["items"]]
