"""G-02b — 잘못된 가입으로는 계정이 생기지 않는다."""


def assert_invalid(res):
    assert res.status_code == 400
    assert res.json()["code"] == "INVALID_PARAM"


def test_auth_signup_missing_key_is_400(signup, username, user_count):
    assert_invalid(signup(username, employee_key=None))
    assert user_count(username) == 0


def test_auth_signup_duplicate_username_is_400(signup, username, query):
    assert signup(username).status_code == 201
    before = query("SELECT * FROM auth.users WHERE username = %s", username)
    assert_invalid(signup(username, password="Other-Passw0rd"))
    assert query("SELECT * FROM auth.users WHERE username = %s", username) == before


def test_auth_signup_short_password_is_400(signup, username, user_count):
    assert_invalid(signup(username, password="Pass12!"))  # 7자. auth_password_min은 8
    assert user_count(username) == 0


def test_auth_signup_blocked_after_repeated_wrong_keys(signup, username, user_count, audit_count):
    for _ in range(5):  # signup_fail_limit. 시험 안에서는 주소(X-Forwarded-For)가 같다
        assert signup(username, employee_key="wrong-key").status_code == 403
    res = signup(username)
    assert res.status_code == 429
    assert res.json()["code"] == "TOO_MANY_ATTEMPTS"
    assert user_count(username) == 0
    assert audit_count("SIGNUP_BLOCKED") == 1
