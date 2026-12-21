"""G-02a — 사원인증키 저장. 돌리기 전에 호스트에서 인증 서비스를 한 번 다시 띄운다(docker compose restart auth)."""
import hashlib
import os

import requests


def test_auth_employee_key_stored_as_hash(query):
    # 인증 서비스가 떠 있다 = 키를 넣는 작업이 두 번째에도 실패하지 않았다
    assert requests.get("http://auth:8080/actuator/health", timeout=10).json()["status"] == "UP"

    key = os.environ["EMPLOYEE_KEY"]
    assert query("SELECT key_hash FROM auth.employee_key") == [(hashlib.sha256(key.encode()).hexdigest(),)]

    # 원문이 DB 어디에도 없다. 서비스 로그는 호스트에서 본다(docker compose logs auth)
    for table in ("users", "employee_key", "signup_attempts", "auth_audit"):
        assert query(f"SELECT count(*) FROM auth.{table} t WHERE t::text LIKE %s", f"%{key}%") == [(0,)]
