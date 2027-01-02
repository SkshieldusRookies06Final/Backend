-- 알림 alerts · 상태 변경 이력 alert_history · 보고·검증 서비스가 읽는 뷰 둘(G07a-T-001).
-- 정본: G-07 명세 "스키마 파일" · 열과 제약은 02-3_Alert.md "알림 테이블"(다르면 알림 명세가 맞다).
-- 스키마 다섯(ADR-173) 가운데 alert에 둔다. 관리 계정으로 돌므로 이름 앞에 스키마를 붙인다(03_auth_schema.sh와 같다).
-- 여러 번 돌려도 결과가 같다(G-01 "초기화 파일과 차례"). 열을 더할 때는 ALTER TABLE … ADD COLUMN IF NOT EXISTS를 아래에 더한다.
-- 계정 권한은 G-01의 10_service_accounts.sh가 준다. 이 파일은 계정을 만들지 않는다.
-- 이 파일을 고치는 PR은 알림 서비스를 만드는 사람 한 명 이상이 승인한다. 뷰를 바꾸면 G-21 · G-27 · G-28 담당에게 알린다.

CREATE SCHEMA IF NOT EXISTS alert;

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

-- 보고·검증 서비스(report_service)는 이 뷰 둘만 읽는다(ADR-175). 열 이름과 타입은 테이블이 바뀌어도 그대로 둔다.
CREATE OR REPLACE VIEW alert.report_alerts_v AS
  SELECT id, detection_id, rule_id, source_type, priority, group_key, matched_rules,
         occurred_at, detected_at, status, verdict
  FROM alert.alerts;
CREATE OR REPLACE VIEW alert.report_alert_history_v AS
  SELECT alert_id, from_status, to_status, changed_by, changed_at
  FROM alert.alert_history;
