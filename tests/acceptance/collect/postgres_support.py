import subprocess
import time

POSTGRES_IMAGE = "postgres:17-alpine"
WAIT_LIMIT_SECONDS = 60    # DB가 켜지기를 기다리는 시간

# G-01 명세의 자산 · GeoIP 테이블과 같은 칸
CREATE_TABLES = """
CREATE SCHEMA enrich;
CREATE TABLE enrich.assets (
    host_value        text PRIMARY KEY,
    asset_name        text NOT NULL,
    asset_criticality text NOT NULL
);
CREATE TABLE enrich.geoip (
    network      cidr    PRIMARY KEY,
    country_code char(2) NOT NULL
);
"""

# 빈 PostgreSQL을 띄우고 자산 · GeoIP 테이블을 만듦
# mount: 컨테이너에 붙일 폴더. "내 PC 경로:컨테이너 경로"
def start_postgres(container, mount):
    result = subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", container,
         # 밖으로 포트를 열지 않아 비밀번호 없이 씀
         "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
         "-v", f"{mount}:ro",    # 읽기 전용
         POSTGRES_IMAGE],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert result.returncode == 0, result.stderr

    wait_until_ready(container)
    run_sql(container, CREATE_TABLES)

# DB가 접속을 받을 때까지 1초마다 확인
def wait_until_ready(container):
    command = ["docker", "exec", container,
               "pg_isready", "-h", "127.0.0.1"]
    deadline = time.monotonic() + WAIT_LIMIT_SECONDS

    while time.monotonic() < deadline:
        result = subprocess.run(command, capture_output=True)
        if result.returncode == 0:
            return
        time.sleep(1)

    raise TimeoutError("PostgreSQL이 켜지지 않음")

# 컨테이너를 멈추고 지움. 이미 없으면 그냥 넘어감
def stop_postgres(container):
    subprocess.run(
        ["docker", "rm", "-f", container],
        capture_output=True,
    )

# 컨테이너 안의 psql로 SQL을 실행하고 출력된 값을 돌려줌
def run_sql(container, sql):
    result = subprocess.run(
        ["docker", "exec", "-i", container,
         "psql", "-U", "postgres", "-At"],
        input=sql, capture_output=True,
        text=True, encoding="utf-8",
    )
    # SQL이 틀려도 psql은 계속 진행하므로 출력도 확인
    assert result.returncode == 0, result.stderr
    assert "ERROR" not in result.stderr, result.stderr
    return result.stdout.strip()