-- G-01 명세 (01_detect_rules.sql): 탐지 규칙 테이블
CREATE TABLE IF NOT EXISTS detect.detect_rules (
  id           text         PRIMARY KEY,
  name         text         NOT NULL,
  engine       text         NOT NULL CHECK (engine IN ('simple','threshold')),
  source_types text[]       NOT NULL,
  condition    jsonb        NOT NULL,
  on_missing   text         CHECK (on_missing IN ('skip')),
  priority     text         NOT NULL CHECK (priority IN ('P1','P2','P3')),
  group_by     text         NOT NULL,
  description  text,
  updated_at   timestamptz  NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION detect.detect_rules_touch() RETURNS trigger AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS detect_rules_touch ON detect.detect_rules;
CREATE TRIGGER detect_rules_touch BEFORE INSERT OR UPDATE ON detect.detect_rules
  FOR EACH ROW EXECUTE PROCEDURE detect.detect_rules_touch();
