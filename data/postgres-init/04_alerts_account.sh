#!/bin/sh
# 알림 서비스의 DB 계정 alert_service — G-01의 10_service_accounts.sh가 develop에 들어올 때까지 쓰는 임시 파일(G07a-T-002).
# 10_service_accounts.sh가 들어오면 이 파일을 지운다. 권한은 G-01 "서비스마다의 DB 계정"의 alert_service 줄 가운데
# 알림 테이블 둘과 규칙 이름 읽기만 준다(responses · blocked_ips · blocked_accounts는 그 테이블을 만드는 스토리가 준다).
# 04_alerts.sql 뒤에 돈다('.' < '_'). 여러 번 돌려도 결과가 같다. 이미 쓰던 볼륨에서는 손으로 한 번 돌린다:
#   docker compose -f infra/docker-compose.yml --env-file .env exec postgres sh /docker-entrypoint-initdb.d/04_alerts_account.sh
set -eu
: "${ALERT_DB_PASSWORD:?.env.secrets에 ALERT_DB_PASSWORD가 없다}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "${POSTGRES_DB:-$POSTGRES_USER}" \
  -v alert_password="$ALERT_DB_PASSWORD" <<'SQL'
BEGIN;

SELECT 'CREATE ROLE alert_service LOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'alert_service') \gexec
ALTER ROLE alert_service LOGIN PASSWORD :'alert_password';
ALTER ROLE alert_service SET search_path = alert;  -- 서비스의 SQL은 자기 테이블 이름만 적는다(ADR-173)

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('GRANT CONNECT ON DATABASE %I TO alert_service', current_database()) \gexec
GRANT USAGE ON SCHEMA alert TO alert_service;
-- 알림 처리 작업은 행을 만들고 ON CONFLICT가 detection_id를 읽는다. 이력은 INSERT · SELECT만(UPDATE · DELETE 없음)
GRANT SELECT, INSERT ON alert.alerts, alert.alert_history TO alert_service;
GRANT UPDATE (status, assignee_id, verdict, updated_at, ml_probability) ON alert.alerts TO alert_service;
GRANT USAGE ON SEQUENCE alert.alerts_id_seq, alert.alert_history_id_seq TO alert_service;

-- 응답의 rule_name(ADR-152). detect_rules(01_detect_rules.sql — G-01)가 아직 없으면 건너뛴다
SELECT 'GRANT USAGE ON SCHEMA detect TO alert_service'
WHERE to_regclass('detect.detect_rules') IS NOT NULL \gexec
SELECT 'GRANT SELECT (id, name) ON detect.detect_rules TO alert_service'
WHERE to_regclass('detect.detect_rules') IS NOT NULL \gexec

COMMIT;
SQL
