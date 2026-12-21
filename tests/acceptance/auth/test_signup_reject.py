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
