-- 시험 전용 스키마. G07a-T-001의 data/postgres-init/04_alerts.sql이 develop에 들어오면 그것을 읽도록 바꾼다.
-- alerts · alert_history는 G-07 명세 "스키마 파일"의 SQL 그대로다.
-- detect_rules는 알림 서비스가 읽는 id · name만 둔다(G-01 01_detect_rules.sql의 일부).

CREATE TABLE IF NOT EXISTS detect_rules (
  id   text PRIMARY KEY,
  name text NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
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
CREATE INDEX IF NOT EXISTS ix_alerts_list    ON alerts (status, priority, occurred_at DESC);
CREATE INDEX IF NOT EXISTS ix_alerts_created ON alerts (created_at);
CREATE TABLE IF NOT EXISTS alert_history (
  id          bigserial    PRIMARY KEY,
  alert_id    bigint       NOT NULL REFERENCES alerts (id),
  from_status text         CHECK (from_status IN ('NEW','ACK','CLOSED')),
  to_status   text         NOT NULL CHECK (to_status IN ('NEW','ACK','CLOSED')),
  memo        text,
  changed_by  text         NOT NULL,
  changed_at  timestamptz  NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_alert_history_alert ON alert_history (alert_id);

-- alert_service 계정의 권한(G-07 명세 "스키마 파일"). 서비스는 이 계정으로 붙어, 권한 밖을 건드리면 시험이 깨진다.
CREATE ROLE alert_service LOGIN PASSWORD 'alert_service';
GRANT SELECT ON alerts TO alert_service;
GRANT UPDATE (status, assignee_id, verdict, updated_at, ml_probability) ON alerts TO alert_service;
GRANT SELECT, INSERT ON alert_history TO alert_service;
GRANT USAGE ON SEQUENCE alert_history_id_seq TO alert_service;
GRANT SELECT (id, name) ON detect_rules TO alert_service;
