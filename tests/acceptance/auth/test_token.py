"""G-02d — 로그인한 사람만 화면과 API를 쓴다."""
import os
import time

import jwt
import pytest


@pytest.fixture
def token(signup, login, username):
    assert signup(username).status_code == 201
    return login(username).json()["access_token"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_auth_api_without_token_is_401(gateway):
    res = gateway.get("/auth/me")
    assert res.status_code == 401
    assert res.json()["code"] == "UNAUTHORIZED"


def test_auth_expired_token_is_401(gateway, username):
    now = int(time.time())
    claims = {"sub": username, "iat": now - 7200, "exp": now - 3600}
    expired = jwt.encode(claims, os.environ["JWT_SECRET"], algorithm="HS256")
    res = gateway.get("/auth/me", headers=bearer(expired))
    assert res.status_code == 401
    assert res.json()["code"] == "UNAUTHORIZED"


def test_auth_me_returns_token_owner(gateway, token, username):
    res = gateway.get("/auth/me", headers=bearer(token))
    assert res.status_code == 200
    assert res.json() == {"username": username}


def test_auth_gateway_replaces_user_header(gateway, signup, token, username, other_username):
    assert signup(other_username).status_code == 201
    res = gateway.get("/auth/me", headers={**bearer(token), "X-User-Id": other_username})
    assert res.status_code == 200
    assert res.json()["username"] == username
