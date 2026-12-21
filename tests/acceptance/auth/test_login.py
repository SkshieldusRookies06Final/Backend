"""G-02c — 가입한 계정으로 로그인해 토큰을 받는다."""
import os

import jwt
import pytest

from .conftest import PASSWORD


@pytest.fixture
def account(signup, username):
    assert signup(username).status_code == 201
    return username


def test_auth_login_returns_token(login, account, audit_count):
    res = login(account)
    assert res.status_code == 200
    body = res.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 3600
    claims = jwt.decode(body["access_token"], os.environ["JWT_SECRET"], algorithms=["HS256"])
    assert claims["sub"] == account
    assert claims["exp"] - claims["iat"] == 3600
    assert audit_count("LOGIN_OK") == 1


def test_auth_wrong_password_is_401(login, account, audit_count):
    res = login(account, "wrong-password")
    assert res.status_code == 401
    assert res.json()["code"] == "AUTH_FAILED"
    assert audit_count("LOGIN_FAIL") == 1


def test_auth_unknown_user_looks_same_as_wrong_password(login, account, other_username):
    wrong = login(account, "wrong-password")
    unknown = login(other_username, "wrong-password")
    assert unknown.status_code == 401
    assert unknown.json()["code"] == "AUTH_FAILED"
    assert unknown.content == wrong.content


def test_auth_password_never_in_response(signup, login, username, query):
    responses = [signup(username), login(username)]
    assert [r.status_code for r in responses] == [201, 200]
    [(stored_hash,)] = query("SELECT password_hash FROM auth.users WHERE username = %s", username)
    for res in responses:
        for secret in (PASSWORD, stored_hash, os.environ["EMPLOYEE_KEY"]):
            assert secret not in res.text
