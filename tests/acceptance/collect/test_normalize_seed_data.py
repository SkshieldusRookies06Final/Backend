import pytest

from pathlib import Path
from uuid import uuid4
from postgres_support import (
    run_sql,
    start_postgres,
    stop_postgres,
)

BACKEND_REPO = Path(__file__).resolve().parents[3]
SEED_DIR = BACKEND_REPO / "data/postgres-init"
SEED_FILES = ["96_seed_assets.sql", "97_seed_geoip.sql"]

# 97번 SQL이 CSV를 읽는 컨테이너 안의 위치
GEOIP_DIR = "/docker-entrypoint-initdb.d/geoip"

# 시험에만 쓰는 빈 DB를 띄우고, 시험이 끝나면 지움
@pytest.fixture
def postgres():
    container = f"test-seed-{uuid4().hex}"
    try:
        start_postgres(
            container, f"{SEED_DIR / 'geoip'}:{GEOIP_DIR}")
        yield container    # 시험이 끝날 때까지 여기서 멈춤
    finally:
        stop_postgres(container)

# 초기 데이터를 넣는 SQL 두 개를 차례로 실행
def seed(container):
    for name in SEED_FILES:
        sql = (SEED_DIR / name).read_text(encoding="utf-8")
        run_sql(container, sql)

# 테이블의 행 수와, 모든 행의 값으로 계산한 해시를 구함
def read_table(container, table, key):
    count, digest = run_sql(container, f"""
        SELECT count(*), md5(string_agg(
            t::text, ',' ORDER BY {key}
        ))
        FROM {table} t;
    """).split("|")
    return int(count), digest

# 초기 데이터를 두 번 넣어도 행 수와 값이 그대로인지 확인
def test_normalize_seed_data_twice_keeps_row_count(postgres):

    # 한 번 넣은 뒤의 두 테이블
    seed(postgres)
    assets = read_table(postgres, "enrich.assets", "host_value")
    geoip = read_table(postgres, "enrich.geoip", "network")

    # 0줄끼리 같아서 통과하지 않도록 먼저 확인
    assert assets[0] > 0, "자산이 한 줄도 없음"
    assert geoip[0] > 0, "GeoIP가 한 줄도 없음"

    # 초기 데이터를 한 번 더 넣어도 행 수와 값이 같아야 함
    seed(postgres)
    assert read_table(postgres, "enrich.assets", "host_value") == assets
    assert read_table(postgres, "enrich.geoip", "network") == geoip