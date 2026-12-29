"""G-02a — 맞는 사원인증키로 계정을 만든다."""
import bcrypt

from .conftest import PASSWORD


def test_auth_signup_with_valid_key_creates_user(signup, username, user_count, audit_count):
    res = signup(username)
    assert res.status_code == 201
    assert res.json()["username"] == username
    assert user_count(username) == 1
    assert audit_count("SIGNUP_OK") == 1


def test_auth_signup_same_key_allows_second_user(signup, username, other_username, user_count):
    assert signup(username).status_code == 201
    assert signup(other_username).status_code == 201
    assert user_count(username) == 1
    assert user_count(other_username) == 1


def test_auth_password_stored_as_hash(signup, username, query):
    assert signup(username).status_code == 201
    [(stored, row)] = query("SELECT password_hash, u::text FROM auth.users u WHERE username = %s", username)
    assert PASSWORD not in row
    assert stored.startswith("$2")
    assert bcrypt.checkpw(PASSWORD.encode(), stored.encode())


def test_auth_signup_wrong_key_is_403(signup, username, user_count, audit_count):
    res = signup(username, employee_key="wrong-key")
    assert res.status_code == 403
    assert res.json()["code"] == "FORBIDDEN"
    assert user_count(username) == 0
    assert audit_count("SIGNUP_BAD_KEY") == 1
