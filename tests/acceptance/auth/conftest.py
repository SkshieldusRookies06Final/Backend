"""가입과 로그인 시험이 같이 쓰는 도우미."""
import os
import uuid

import pytest

PASSWORD = "Passw0rd!"


@pytest.fixture
def username():
    """실행마다 새 아이디(영문 소문자로 시작하는 13자)."""
    return "t" + uuid.uuid4().hex[:12]


@pytest.fixture
def other_username():
    return "t" + uuid.uuid4().hex[:12]


@pytest.fixture
def signup(gateway):
    """맞는 키로 가입한다. 바꿀 값만 넘기고, None이면 그 값을 뺀다."""
    def run(username, **changes):
        body = {"username": username, "password": PASSWORD, "employee_key": os.environ["EMPLOYEE_KEY"], **changes}
        return gateway.post("/auth/signup", {k: v for k, v in body.items() if v is not None})
    return run


@pytest.fixture
def user_count(query):
    return lambda username: query("SELECT count(*) FROM auth.users WHERE username = %s", username)[0][0]


@pytest.fixture
def audit_count(query, client_ip):
    """이 시험의 주소로 남은 감사 기록만 센다."""
    return lambda event: query(
        "SELECT count(*) FROM auth.auth_audit WHERE event = %s AND client_ip = %s", event, client_ip)[0][0]


@pytest.fixture
def login(gateway):
    return lambda username, password=PASSWORD: gateway.post(
        "/auth/login", {"username": username, "password": password})
