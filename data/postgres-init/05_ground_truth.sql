-- G-01 & G-14 명세 (05_ground_truth.sql): 검증 데이터 테이블
CREATE TABLE IF NOT EXISTS report.ground_truth (
  id             bigserial    PRIMARY KEY,
  started_at     timestamptz  NOT NULL,
  ended_at       timestamptz  NOT NULL,
  tool           text         NOT NULL CHECK (tool IN ('replay','gotestwaf','manual')),
  purpose        text         NOT NULL CHECK (purpose IN ('eval','dev','demo')),
  technique      text         NOT NULL,
  target         text         NOT NULL,
  expected_rules text[]       NOT NULL CHECK (cardinality(expected_rules) >= 1),
  source_dataset text,
  written_by     text         NOT NULL,
  written_at     timestamptz  NOT NULL DEFAULT now(),
  is_late        boolean      NOT NULL,
  CHECK (started_at <= ended_at),
  CHECK (tool <> 'replay' OR source_dataset IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS ix_ground_truth_range ON report.ground_truth (started_at, ended_at);
