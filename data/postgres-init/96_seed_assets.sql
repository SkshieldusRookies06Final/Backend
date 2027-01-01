-- 자산 테이블의 초기 데이터 (G04c-T-001)
-- 자산 테이블에 초기 데이터를 삽입하는 SQL

-- 이 파일이 오류가 나도 DB가 중단되지 않음
\set ON_ERROR_STOP off

BEGIN;  -- 트랜잭션 시작

-- 임시 테이블을 만들어 실제 assets 테이블에 데이터를 삽입하기 전 데이터 검사 
CREATE TEMP TABLE seed_assets (
    host_value text,
    asset_name text,
    asset_criticality text
) ON COMMIT DROP;

-- 관제 대상 자원과 중요도 데이터를 임시 테이블에 삽입
-- Juice Shop은 host 값이 정해지면 추가
INSERT INTO seed_assets (host_value, asset_name, asset_criticality) VALUES
    ('iam.amazonaws.com', 'IAM', 'high'),   -- 계정, 권한 관리
    ('cloudtrail.amazonaws.com', 'CloudTrail', 'high'), -- AWS 활동 기록
    ('logs.amazonaws.com', 'CloudWatch Logs', 'high'),  -- 로그 저장
    ('signin.amazonaws.com', '콘솔 로그인', 'high'),    -- AWS 웹 콘솔 로그인
    ('kms.amazonaws.com', 'KMS', 'high'),   -- 암호화 키 관리
    ('sts.amazonaws.com', 'STS', 'medium'), -- 임시 권한 발급
    ('ec2.amazonaws.com', 'EC2', 'medium'), -- 가상 서버
    ('s3.amazonaws.com', 'S3', 'medium'),   -- 파일 저장소
    ('ecr.amazonaws.com', 'ECR', 'low'),    -- 컨테이너 이미지 저장소
    ('elasticloadbalancing.amazonaws.com', 'ELB', 'low'),   -- 로드밸런서
    ('monitoring.amazonaws.com', 'CloudWatch 지표', 'low'), -- 서버 성능 수치
    ('Login-acl', '웹 ACL', 'high');    -- 웹 방화벽

-- assets 테이블은 중요도 값에 대한 검사를 진행하지 않으므로 진짜 테이블에 옮기기 전에 검사
-- 틀린 중요도 값이 있으면 오류 발생
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM seed_assets
        WHERE asset_criticality IS NULL
            OR asset_criticality NOT IN ('high', 'medium', 'low')
    )
    THEN
        RAISE EXCEPTION 'Invalid asset_criticality value found in seed_assets table';
    END IF;
END 
$$;

-- 검사에 통과하면 실제 assets 테이블로 데이터를 옮김
INSERT INTO enrich.assets (host_value, asset_name, asset_criticality)
(
    SELECT host_value, asset_name, asset_criticality
    FROM seed_assets
)
ON CONFLICT DO NOTHING; -- 이미 있는 자산이면 오류를 내지 않고 건너뛰기

COMMIT;  -- 트랜잭션 커밋