-- 시험 전용 스키마. G-01 · G07a-T-001의 초기화 파일(data/postgres-init)이 develop에 들어오면 그것을 읽도록 바꾼다.
-- 기준: G-07 명세 "스키마 파일"(ADR-173 · ADR-175 · ADR-176).
-- 스키마 다섯(ADR-173) 가운데 알림 서비스가 닿는 둘만 만든다 — alert(자기 스키마) · detect(규칙 이름 읽기 예외).
-- public에는 테이블을 두지 않는다. 그래서 코드가 스키마 이름을 빠뜨리면 시험이 깨진다.

CREATE SCHEMA IF NOT EXISTS alert;
CREATE SCHEMA IF NOT EXISTS detect;

-- detect.detect_rules — 알림 서비스가 읽는 id · name만 둔다(G-01 01_detect_rules.sql의 일부).
CREATE TABLE IF NOT EXISTS detect.detect_rules (
  id   text PRIMARY KEY,
  name text NOT NULL
);

-- alert.alerts · alert.alert_history — G-07 명세 "스키마 파일"의 SQL에 스키마 이름을 붙인 것이다.
CREATE TABLE IF NOT EXISTS alert.alerts (
  id             bigserial         PRIMARY KEY,
  detection_id   char(64)          NOT NULL,
  rule_id        text              NOT NULL,
  engine         text              NOT NULL CHECK (engine IN ('simple','threshold')),
  source_type    text              NOT NULL CHECK (source_type IN ('cloudtrail','aws_waf','web')),
  priority       text              NOT NULL CHECK (priority IN ('P1','P2','P3')),
  group_key      jsonb             NOT NULL,
  matched_rules  jsonb             NOT NULL,
  occurred_at    timestamptz       NOT NULL,
  detected_at    timestamptz       NOT NULL,
  response       text,
  created_at     timestamptz       NOT NULL DEFAULT now(),
  status         text              NOT NULL DEFAULT 'NEW' CHECK (status IN ('NEW','ACK','CLOSED')),
  verdict        text              CHECK (verdict IN ('TRUE_POSITIVE','FALSE_POSITIVE','BENIGN')),
  assignee_id    text,
  updated_at     timestamptz       NOT NULL DEFAULT now(),
  ml_probability double precision  CHECK (ml_probability BETWEEN 0 AND 1),
  CONSTRAINT uq_alerts_detection_id UNIQUE (detection_id),
  CONSTRAINT ck_alerts_status_columns CHECK (
       (status = 'NEW'    AND assignee_id IS NULL     AND verdict IS NULL)
    OR (status = 'ACK'    AND assignee_id IS NOT NULL AND verdict IS NULL)
    OR (status = 'CLOSED' AND assignee_id IS NOT NULL AND verdict IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS ix_alerts_list    ON alert.alerts (status, priority, occurred_at DESC);
CREATE INDEX IF NOT EXISTS ix_alerts_created ON alert.alerts (created_at);
CREATE TABLE IF NOT EXISTS alert.alert_history (
  id          bigserial    PRIMARY KEY,
  alert_id    bigint       NOT NULL REFERENCES alert.alerts (id),
  from_status text         CHECK (from_status IN ('NEW','ACK','CLOSED')),
  to_status   text         NOT NULL CHECK (to_status IN ('NEW','ACK','CLOSED')),
  memo        text,
  changed_by  text         NOT NULL,
  changed_at  timestamptz  NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_alert_history_alert ON alert.alert_history (alert_id);

-- 보고·검증 서비스가 읽는 읽기 전용 뷰 둘(ADR-175 · G-07 명세 "스키마 파일").
CREATE OR REPLACE VIEW alert.report_alerts_v AS
  SELECT id, detection_id, rule_id, source_type, priority, group_key, matched_rules,
         occurred_at, detected_at, status, verdict
  FROM alert.alerts;
CREATE OR REPLACE VIEW alert.report_alert_history_v AS
  SELECT alert_id, from_status, to_status, changed_by, changed_at
  FROM alert.alert_history;

-- alert_service 계정 — 기본 스키마는 alert, 들어갈 수 있는 스키마는 alert · detect(기본 설계서 "테이블의 주인").
-- 알림 처리 작업(ADR-176)도 같은 계정이라 두 테이블 INSERT · SELECT · 두 시퀀스 USAGE를 준다(G-07 명세 "스키마 파일").
-- alerts의 UPDATE는 요원 처리와 정탐 확률 열에만 준다. 서비스가 권한이나 스키마 밖을 건드리면 시험이 깨진다.
CREATE ROLE alert_service LOGIN PASSWORD 'alert_service';
ALTER ROLE alert_service SET search_path = alert;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA alert, detect TO alert_service;
GRANT SELECT, INSERT ON alert.alerts, alert.alert_history TO alert_service;
GRANT UPDATE (status, assignee_id, verdict, updated_at, ml_probability) ON alert.alerts TO alert_service;
GRANT USAGE ON SEQUENCE alert.alerts_id_seq, alert.alert_history_id_seq TO alert_service;
GRANT SELECT (id, name) ON detect.detect_rules TO alert_service;
