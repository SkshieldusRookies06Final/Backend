-- R-023: NoSQL Injection (G-17a · P2 · aws_waf · src_ip)
-- ============================================================
-- [추가 시작] 2026-12-23 G-18 GoTestWAF 대응: URL 인코딩된 공격 탐지
--   condition의 3~4번째 줄이 추가한 조건이다. 1~2번째 줄은 기존 그대로다.
--   (JSON 안에는 주석을 쓸 수 없어 여기에 적는다)
--   새로 잡는 것:
--     1) db.이름.insert( 의 괄호 인코딩(%28)
--     2) 새 연산자: $or · $and · $nor (뒤에 : = ] 가 올 때만)
--     3) 서버를 붙잡는 반복문: do{ … }while(
--   읽는 법: %(?:25)*7b 는 %7b · %257b 를 모두 뜻한다.
-- [추가 끝]
-- ============================================================
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-023',
  'NoSQL Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)(\\$(ne|gt|gte|lt|lte|regex|where|exists)\\b|%24(ne|gt|gte|lt|lte|regex|where|exists)\\b|db\\.[a-z0-9_]+\\.(find|insert|drop|remove)\\()"},
    {"field": "url_query", "op": "regex", "value": "(?i)(\\$(ne|gt|gte|lt|lte|regex|where|exists)\\b|%24(ne|gt|gte|lt|lte|regex|where|exists)\\b|db\\.[a-z0-9_]+\\.(find|insert|drop|remove)\\()"},
    {"field": "url_path", "op": "regex", "value": "(?i)(?:db\\.[a-z0-9_]+\\.(?:find|insert|drop|remove)(?:\\(|%(?:25)*(?:28))|(?:\\$|%(?:25)*(?:24))(?:or|and|nor)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:[:=\\]]|%(?:25)*(?:3a|3d|5d))|do(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\{|%(?:25)*(?:7b)).{0,200}(?:\\}|%(?:25)*(?:7d))(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*while(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\(|%(?:25)*(?:28)))"},
    {"field": "url_query", "op": "regex", "value": "(?i)(?:db\\.[a-z0-9_]+\\.(?:find|insert|drop|remove)(?:\\(|%(?:25)*(?:28))|(?:\\$|%(?:25)*(?:24))(?:or|and|nor)(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:[:=\\]]|%(?:25)*(?:3a|3d|5d))|do(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\{|%(?:25)*(?:7b)).{0,200}(?:\\}|%(?:25)*(?:7d))(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*while(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:\\(|%(?:25)*(?:28)))"}
  ]}$json$::jsonb,
  'skip',
  'P2',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 NoSQL 연산자·쿼리 주입 시도 탐지'
)
ON CONFLICT (id) DO NOTHING;
