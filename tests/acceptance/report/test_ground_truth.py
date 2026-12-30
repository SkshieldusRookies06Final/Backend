"""G-14a — 요원이 일으킨 공격을 검증 데이터에 한 줄 적는다."""
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest

ANALYST = "analyst01"


@pytest.fixture
def token():
    """로그인한 요원의 토큰. 가입 · 로그인은 G-02의 시험이 보므로 여기서는 같은 키로 바로 만든다."""
    now = int(time.time())
    return jwt.encode({"sub": ANALYST, "iat": now, "exp": now + 600}, os.environ["JWT_SECRET"], algorithm="HS256")


@pytest.fixture
def db_now(query):
    """적은 시각은 PostgreSQL의 시계로 찍으므로 시험도 그 시계를 쓴다."""
    return lambda: query("SELECT now()")[0][0].astimezone(timezone.utc)


@pytest.fixture
def target():
    """실행마다 새 대상. 저장된 줄에서 이 시험이 적은 줄만 찾는 데 쓴다."""
    return "test-" + uuid.uuid4().hex[:12]


@pytest.fixture
def stored(query, target):
    return lambda: query("SELECT id, written_by, written_at, is_late FROM report.ground_truth WHERE target = %s", target)


def row(target, ended_at):
    return {
        "started_at": (ended_at - timedelta(seconds=2)).isoformat(),
        "ended_at": ended_at.isoformat(),
        "tool": "replay",
        "purpose": "dev",
        "technique": "루트 계정의 MFA를 끈다",
        "target": target,
        "expected_rules": ["R-002"],
        "source_dataset": "Splunk",
    }


def add(gateway, body, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return gateway.request("POST", "/ground-truth", json=body, headers=headers)


def instant(text):
    return datetime.fromisoformat(text)


def test_gt_add_row_is_stored(gateway, token, db_now, target, stored):
    before = db_now()
    body = row(target, before)
    res = add(gateway, body, token)
    after = db_now()

    assert res.status_code == 201
    [(row_id, written_by, written_at, is_late)] = stored()
    assert written_by == ANALYST
    assert before <= written_at <= after
    assert is_late is False

    saved = res.json()
    assert set(saved) == set(body) | {"id", "written_by", "written_at", "is_late"}
    assert (saved["id"], saved["written_by"], saved["is_late"]) == (row_id, ANALYST, False)
    assert instant(saved["written_at"]) == written_at
    for name in ("started_at", "ended_at"):
        assert saved[name].endswith("Z")
        assert instant(saved[name]) == instant(body[name])
    for name in ("tool", "purpose", "technique", "target", "expected_rules", "source_dataset"):
        assert saved[name] == body[name]


def test_gt_late_row_is_flagged(gateway, token, db_now, target, stored):
    res = add(gateway, row(target, db_now() - timedelta(seconds=610)), token)
    assert res.status_code == 201
    assert res.json()["is_late"] is True
    assert [is_late for *_, is_late in stored()] == [True]


def test_gt_requires_token(gateway, db_now, target, stored):
    res = add(gateway, row(target, db_now()))
    assert res.status_code == 401
    assert res.json()["code"] == "UNAUTHORIZED"
    assert stored() == []
