-- -----------------------------------------------------------------------------
--  탐지 규칙 테이블 ( 열 10칸 )
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detect_rules (
    id           text         PRIMARY KEY,                    -- 규칙 번호 (R- + 숫자 세 자리)
    name         text         NOT NULL,                       -- 규칙 이름 (규칙에 대한 관제 요원이 볼 이름)
    engine       text         NOT NULL CHECK (engine IN ('simple','threshold')), -- 탐지 모델, 건수 모델
    source_types text[]       NOT NULL,                       -- cloudtrail · aws_waf · web
    condition    jsonb        NOT NULL,                       -- 조건 JSON. JSON 유효성은 DB가 본다
    on_missing   text         CHECK (on_missing IN ('skip')), -- 비우면 skip
    priority     text         NOT NULL CHECK (priority IN ('P1','P2','P3')),
    group_by     text         NOT NULL,                       -- 그룹 키 필드 하나
    description  text,                                        -- 선택. NULL 허용
    updated_at   timestamptz  NOT NULL DEFAULT now()          -- 트리거가 바꾼 시각을 찍는다(TH-21)
);
-- ----------------------------------------------------------------------------------
-- 로컬 검증용 샘플 규칙
-- ----------------------------------------------------------------------------------
INSERT INTO detect_rules (id, name, engine, source_types, condition, on_missing, priority, group_by, description, updated_at)
VALUES (
   'R-002',
   '루트 계정 사용',
   'simple',
   ARRAY['cloudtrail'],
   '{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}'::jsonb,
   'skip',
   'P1',
   'cloud_account',
   '행위 계정의 종류가 Root인 모든 활동(조회 포함)에 울린다.',
   now()
)
ON CONFLICT (id) DO NOTHING;

-- ---------------------------------------------------------------------------
-- 2. 수정 시각 트리거
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION detect_rules_touch() RETURNS trigger AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS detect_rules_touch ON detect_rules;
CREATE TRIGGER detect_rules_touch BEFORE INSERT OR UPDATE ON detect_rules
    FOR EACH ROW EXECUTE PROCEDURE detect_rules_touch();

-- ----------------------------------------------------------------------------------------