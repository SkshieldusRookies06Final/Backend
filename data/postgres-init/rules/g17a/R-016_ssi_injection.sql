-- R-016: SSI Injection (G-17a · P1 · aws_waf · src_ip)
-- ============================================================
-- [추가 시작] 2026-12-23 G-18 GoTestWAF 대응: URL 인코딩된 공격 탐지
--   condition의 3~4번째 줄이 추가한 조건이다. 1~2번째 줄은 기존 그대로다.
--   (JSON 안에는 주석을 쓸 수 없어 여기에 적는다)
--   새로 잡는 것:
--     1) <!--#exec 의 < ! # 인코딩(%3C%21--%23exec)
--     2) 이중 인코딩(%253C%2521--%2523exec)
--   읽는 법: %(?:25)*7b 는 %7b · %257b 를 모두 뜻한다.
-- [추가 끝]
-- ============================================================
INSERT INTO detect.detect_rules (
  id, name, engine, source_types, condition, on_missing, priority, group_by, description
) VALUES (
  'R-016',
  'SSI Injection',
  'simple',
  ARRAY['aws_waf'],
  $json${"any": [
    {"field": "url_path", "op": "regex", "value": "(?i)((<!--|%3c!--)\\s*#(exec|include|echo|config|flastmod|fsize)\\b)"},
    {"field": "url_query", "op": "regex", "value": "(?i)((<!--|%3c!--)\\s*#(exec|include|echo|config|flastmod|fsize)\\b)"},
    {"field": "url_path", "op": "regex", "value": "(?i)(?:<|%(?:25)*(?:3c))(?:!|%(?:25)*(?:21))(?:-|%(?:25)*(?:2d)){2}(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:#|%(?:25)*(?:23))(?:exec|include|echo|config|flastmod|fsize)\\b"},
    {"field": "url_query", "op": "regex", "value": "(?i)(?:<|%(?:25)*(?:3c))(?:!|%(?:25)*(?:21))(?:-|%(?:25)*(?:2d)){2}(?:[\\s+]|%(?:25)*(?:20|09|0[a-d]|2b))*(?:#|%(?:25)*(?:23))(?:exec|include|echo|config|flastmod|fsize)\\b"}
  ]}$json$::jsonb,
  'skip',
  'P1',
  'src_ip',
  'AWS WAF 웹 요청(URI·Args) 내 Server-Side Includes(SSI) 주입 탐지'
)
ON CONFLICT (id) DO NOTHING;
