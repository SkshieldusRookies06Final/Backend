#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DC=(docker compose -f "$ROOT_DIR/infra/docker-compose.yml" --env-file "$ROOT_DIR/.env")

python3 - <<PY
import json, subprocess

expected = {
    "postgres": "postgres:17-alpine",
    "kafka": "apache/kafka:4.3.2",
    "nifi": "apache/nifi:2.13.0",
    "elasticsearch": "docker.elastic.co/elasticsearch/elasticsearch-oss:7.10.0",
    "kibana": "docker.elastic.co/kibana/kibana-oss:7.10.1",
    "redis": "redis:8.2",
    "localstack": "localstack/localstack:4.14.0",
}
base = ["docker", "compose", "-f", "$ROOT_DIR/infra/docker-compose.yml", "--env-file", "$ROOT_DIR/.env"]
for svc, img in expected.items():
    cid = subprocess.check_output(base + ["ps", "-q", svc], text=True).strip().splitlines()[0]
    info = json.loads(subprocess.check_output(["docker", "inspect", cid], text=True))[0]
    assert info["State"]["Running"], f"{svc} 미기동"
    assert info["Config"]["Image"] == img, f"{svc} 이미지 불일치: {info['Config']['Image']} != {img}"
    if svc == "kafka":
        envs = dict(e.split("=", 1) for e in info["Config"]["Env"] if "=" in e)
        assert "SSL://" in envs.get("KAFKA_LISTENERS", ""), "SSL 리스너 누락"
        assert "SSL:SSL" in envs.get("KAFKA_LISTENER_SECURITY_PROTOCOL_MAP", ""), "SSL 프로토콜 매핑 누락"
        assert envs.get("KAFKA_AUTO_CREATE_TOPICS_ENABLE", "").lower() == "false", "토픽 자동생성 켜짐"
        log_dir = envs.get("KAFKA_LOG_DIRS", "")
        dests = {m["Destination"] for m in info["Mounts"]}
        assert log_dir and log_dir in dests, f"KAFKA_LOG_DIRS({log_dir}) 볼륨 미마운트: {dests}"
print("[PASS] G01-T-001/docker-images-kafka-listener-volume")
PY

for f in 00_schemas.sql 01_detect_rules.sql 02_enrichment.sql 03_auth_schema.sh 04_alerts.sql 05_ground_truth.sql 06_responses.sql 10_service_accounts.sh; do
  if [[ "$f" == *.sql ]]; then
    "${DC[@]}" exec -T postgres sh -c "psql -v ON_ERROR_STOP=1 -U \"\$POSTGRES_USER\" -d \"\${POSTGRES_DB:-\$POSTGRES_USER}\" -f /docker-entrypoint-initdb.d/$f" >/dev/null
  else
    "${DC[@]}" exec -T postgres bash "/docker-entrypoint-initdb.d/$f" >/dev/null
  fi
  echo "[PASS] G01-T-003/idempotent $f"
done
