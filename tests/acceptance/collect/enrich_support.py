import subprocess

# 로컬 컨테이너 이름
POSTGRES = "postgres"
REDIS = "redis"

# 컨테이너 안에서 명령을 실행하고 출력을 반환
def run_in(container, *command):
    result = subprocess.run(
        ["docker", "exec", container, *command],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()

# 로컬 DB에서 SQL 한 문장을 실행
def run_sql(sql):
    return run_in(
        POSTGRES, "psql",
        "-U", "zerolog", "-d", "zerolog",
        "-qAt", "-c", sql,    # 결과 값만 출력
    )

# 1시간 동안 차단된 IP로 넣고, 지울 때 쓸 id를 반환
def insert_blocked_ip(ip):
    return run_sql(f"""
        INSERT INTO alert.blocked_ips (ip, ends_at)
        VALUES ('{ip}', now() + interval '1 hour')
        RETURNING id
    """)

# 시험 중 넣은 행만 삭제
def delete_blocked_ip(row_id):
    run_sql(f"""
        DELETE FROM alert.blocked_ips WHERE id = {row_id}
    """)

# 이번 시험이 찾을 값만 캐시에서 삭제
def clear_enrich_cache(host, ip):
    run_in(
        REDIS, "redis-cli", "DEL",
        f"enrich:asset:{host}",
        f"enrich:geo:{ip}",
        f"enrich:block:{ip}",
    )