-- 초기 탐지 규칙 등록 파일 (G-01 초기화 차례: 95_seed_rules.sql)
-- 복원 뒤 실행되므로 모든 규칙 파일은 ON CONFLICT (id) DO NOTHING 패턴을 따른다.
-- PostgreSQL docker-entrypoint-initdb.d는 최상위 *.sql만 순서대로 실행하며,
-- 이 파일이 psql \ir(상대 경로 포함)로 규칙별 SQL 파일을 차례로 적재한다.

-- ============================================================================
-- 선행 스키마(G-01: 00_schemas.sql, 01_detect_rules.sql) 존재 여부 확인
-- develop에 G-01이 아직 반영되지 않은 상태에서도 PostgreSQL 초기화가 중단되지
-- 않도록 detect.detect_rules 테이블이 존재할 때만 시드를 실행한다.
-- ============================================================================
SELECT to_regclass('detect.detect_rules') IS NOT NULL AS has_detect_rules \gset

\if :has_detect_rules
  -- ==========================================================================
  -- G-17b: AWS WAF 차단 IP 재접근 규칙 (R-010)
  -- 정본 명세: Document/docs/spec/G-17_WebRules.md, Document/docs/stories/G-17b.md
  -- ==========================================================================
  \ir rules/g17b/R-010_blocklist_reaccess.sql
\else
  \echo 'SKIP 95_seed_rules.sql: detect.detect_rules table does not exist yet (requires G-01 00_schemas.sql & 01_detect_rules.sql).'
\endif
