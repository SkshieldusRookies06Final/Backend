#!/bin/sh
# 인증 서비스의 스키마 auth, 테이블 넷, DB 계정 auth_service를 만든다(G-02 "테이블 정의" · "G-01과 맞춘 것").
# 여러 번 돌려도 결과가 같다. 이미 쓰던 볼륨에서는 손으로 한 번 돌린다:
#   docker compose -f infra/docker-compose.yml --env-file .env exec postgres sh /docker-entrypoint-initdb.d/03_auth_schema.sh
# .sql이 아니라 .sh인 것은 비밀번호를 환경 변수로 받기 위해서다.
set -eu
: "${AUTH_DB_PASSWORD:?.env.secrets에 AUTH_DB_PASSWORD가 없다}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "${POSTGRES_DB:-$POSTGRES_USER}" \
  -v auth_password="$AUTH_DB_PASSWORD" <<'SQL'
BEGIN;

-- 관리 계정으로 도는 SQL이라 테이블 이름 앞에 스키마를 붙인다(기본 설계서 "테이블의 주인").
CREATE SCHEMA IF NOT EXISTS auth;

CREATE TABLE IF NOT EXISTS auth.users (
  id            bigserial    PRIMARY KEY,
  username      varchar(20)  NOT NULL UNIQUE,      -- auth_username_max
  password_hash varchar(60)  NOT NULL,             -- BCrypt 해시는 60자
  created_at    timestamptz  NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS auth.employee_key (
  id         smallint     PRIMARY KEY DEFAULT 1 CHECK (id = 1),  -- 행은 늘 하나
  key_hash   char(64)     NOT NULL,                              -- SHA-256 소문자 16진수
  updated_at timestamptz  NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS auth.signup_attempts (
  client_ip      text         PRIMARY KEY,
  fail_count     integer      NOT NULL DEFAULT 0,
  last_failed_at timestamptz,
  blocked_until  timestamptz
);
CREATE TABLE IF NOT EXISTS auth.auth_audit (
  id        bigserial    PRIMARY KEY,
  logged_at timestamptz  NOT NULL DEFAULT now(),
  event     varchar(20)  NOT NULL
            CHECK (event IN ('SIGNUP_OK','SIGNUP_BAD_KEY','SIGNUP_BLOCKED','LOGIN_OK','LOGIN_FAIL')),
  username  varchar(64),                           -- 요청에 있던 값. 64자를 넘으면 앞 64자만
  client_ip text         NOT NULL
);

-- 계정은 없을 때만 만들고 비밀번호는 늘 맞춘다(CREATE ROLE에는 IF NOT EXISTS가 없다).
SELECT 'CREATE ROLE auth_service LOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'auth_service') \gexec
ALTER ROLE auth_service LOGIN PASSWORD :'auth_password';
ALTER ROLE auth_service SET search_path = auth;  -- 서비스의 SQL은 테이블 이름만 적는다

-- 필요한 권한만 준다. 지우기(DELETE)는 어디에도 주지 않는다.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('GRANT CONNECT ON DATABASE %I TO auth_service', current_database()) \gexec
GRANT USAGE ON SCHEMA auth TO auth_service;
GRANT SELECT, INSERT         ON auth.users           TO auth_service;
GRANT SELECT, INSERT, UPDATE ON auth.employee_key    TO auth_service;
GRANT SELECT, INSERT, UPDATE ON auth.signup_attempts TO auth_service;
GRANT INSERT                 ON auth.auth_audit      TO auth_service;  -- 감사 기록은 넣기만 한다. 읽지 못한다
GRANT USAGE ON SEQUENCE auth.users_id_seq, auth.auth_audit_id_seq TO auth_service;

COMMIT;
SQL
