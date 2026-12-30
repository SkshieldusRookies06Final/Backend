-- G-07 명세 (04_alerts.sql): 알림 및 상태 변경 이력 테이블 (alert 스키마)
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

-- G-27 명세 / ADR-175: report_service 최소 권한 읽기 전용 뷰 (알림 11열 · 이력 5열)
-- assignee_id, ml_probability, memo 등은 제외한다.
CREATE OR REPLACE VIEW alert.report_alerts_v AS
SELECT
  id,
  detection_id,
  rule_id,
  source_type,
  priority,
  group_key,
  matched_rules,
  occurred_at,
  detected_at,
  status,
  verdict
FROM alert.alerts;

CREATE OR REPLACE VIEW alert.report_alert_history_v AS
SELECT
  alert_id,
  from_status,
  to_status,
  changed_by,
  changed_at
FROM alert.alert_history;
