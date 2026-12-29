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
  -- G-17a: AWS WAF 웹 공격 단일 이벤트 규칙 (R-006 ~ R-024, R-010 제외 · 총 18개)
  -- 정본 명세: Document/docs/spec/G-17_WebRules.md, Document/docs/stories/G-17a.md
  -- ==========================================================================
  \ir rules/g17a/R-006_sqli.sql
  \ir rules/g17a/R-007_xss.sql
  \ir rules/g17a/R-008_path_traversal_lfi.sql
  \ir rules/g17a/R-009_rfi.sql
  \ir rules/g17a/R-011_os_cmd_injection.sql
  \ir rules/g17a/R-012_log4j_rce.sql
  \ir rules/g17a/R-013_ldap_injection.sql
  \ir rules/g17a/R-014_ssti.sql
  \ir rules/g17a/R-015_crlf_injection.sql
  \ir rules/g17a/R-016_ssi_injection.sql
  \ir rules/g17a/R-017_sensitive_path.sql
  \ir rules/g17a/R-018_disallowed_method.sql
  \ir rules/g17a/R-019_scanner_ua.sql
  \ir rules/g17a/R-020_abnormal_host.sql
  \ir rules/g17a/R-021_abnormal_jwt.sql
  \ir rules/g17a/R-022_abnormal_origin.sql
  \ir rules/g17a/R-023_nosqli.sql
  \ir rules/g17a/R-024_open_redirect.sql
\else
  \echo 'SKIP 95_seed_rules.sql: detect.detect_rules table does not exist yet (requires G-01 00_schemas.sql & 01_detect_rules.sql).'
\endif

-- ============================================================================
-- G-17b: AWS WAF 차단 IP 재접근 규칙 (R-010)
-- TODO(G17b-T-001): \ir rules/g17b/R-010_blocklist_reaccess.sql 추가
-- ============================================================================

-- ============================================================================
-- G-25 (R-103, R-104): AWS WAF 반복 요청 임계치 규칙
-- TODO(G-25): G-13a 실제 로그 기반 경로·임계치 확정 후 규칙별 파일 추가
--   - R-103: Juice Shop 로그인 경로 반복 요청 (aws_waf, src_ip, P2 초안)
--   - R-104: 비밀번호 재설정 API 반복 요청, 300초 고정 창 3건 이상 (aws_waf, src_ip, P2)
-- ============================================================================
