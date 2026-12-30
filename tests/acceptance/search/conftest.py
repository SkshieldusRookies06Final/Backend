"""검색 시험이 같이 쓰는 도우미."""
import os
import uuid

import pytest


@pytest.fixture
def search(gateway):
    """새 계정으로 로그인하고, 게이트웨이를 거쳐 `GET /api/events`를 부르는 함수를 준다."""
    account = {"username": "t" + uuid.uuid4().hex[:12], "password": "Passw0rd!"}
    signup = gateway.post("/auth/signup", {**account, "employee_key": os.environ["EMPLOYEE_KEY"]})
    assert signup.status_code == 201, signup.text
    login = gateway.post("/auth/login", account)
    assert login.status_code == 200, login.text
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    return lambda **params: gateway.get("/events", params=params, headers=headers)
